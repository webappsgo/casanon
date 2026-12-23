package config

import (
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/mail"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/allowlist"
	"github.com/webappsgo/casanon/src/auth"
	resolverdns "github.com/webappsgo/casanon/src/dns"
	"github.com/webappsgo/casanon/src/geoip"
	"gopkg.in/yaml.v3"
)

func loadFiles(cfg *ServerConfig, args []string) error {
	root := cfg.ConfigDir
	resolvedRoot, rootLinked, err := resolveAppPath(root)
	if err != nil {
		return fmt.Errorf("resolve configuration directory %s: %w", root, err)
	}
	if rootLinked {
		slog.Info("resolved application path", "path", root, "target", resolvedRoot)
	}
	root = resolvedRoot
	cfg.ConfigDir = root
	if err := os.MkdirAll(root, 0700); err != nil {
		return fmt.Errorf("create configuration directory %s: %w", root, err)
	}
	if err := os.Chmod(root, 0700); err != nil {
		return fmt.Errorf("secure configuration directory %s: %w", root, err)
	}
	basePath := filepath.Join(root, "server.yml")
	if err := logAppPathResolution(basePath); err != nil {
		return fmt.Errorf("resolve base configuration file %s: %w", basePath, err)
	}
	initialRun := false
	if _, err := os.Stat(basePath); errors.Is(err, os.ErrNotExist) {
		legacyPath := filepath.Join(root, "server.yaml")
		if _, legacyErr := os.Stat(legacyPath); legacyErr == nil {
			target, _, resolveErr := resolveAppPath(basePath)
			if resolveErr != nil {
				return fmt.Errorf("resolve legacy configuration target %s: %w", basePath, resolveErr)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
				return fmt.Errorf("create legacy configuration directory %s: %w", filepath.Dir(target), err)
			}
			if err := os.Rename(legacyPath, target); err != nil {
				return fmt.Errorf("migrate %s: %w", legacyPath, err)
			}
		} else {
			if err := writeInitialConfig(basePath); err != nil {
				return err
			}
			initialRun = true
			if err := seedInitialSMTPConfig(basePath); err != nil {
				return err
			}
			if err := seedInitialI2PConfig(basePath); err != nil {
				return err
			}
		}
	} else if err != nil {
		return fmt.Errorf("inspect configuration %s: %w", basePath, err)
	}
	if err := enforcePrivateFile(basePath); err != nil {
		return err
	}
	merged := make(map[string]any)
	baseLoaded := false
	if err := mergeConfigFile(merged, basePath); err != nil {
		slog.Error("configuration file could not be parsed", "path", basePath, "error", err)
	} else {
		baseLoaded = true
	}
	dropInDir := filepath.Join(root, "server.d")
	if err := logAppPathResolution(dropInDir); err != nil {
		return fmt.Errorf("resolve configuration drop-in directory %s: %w", dropInDir, err)
	}
	dropInDir, _, err = resolveAppPath(dropInDir)
	if err != nil {
		return fmt.Errorf("resolve configuration drop-in directory %s: %w", dropInDir, err)
	}
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		return fmt.Errorf("create configuration drop-in directory %s: %w", dropInDir, err)
	}
	if err := os.Chmod(dropInDir, 0700); err != nil {
		return fmt.Errorf("secure configuration drop-in directory %s: %w", dropInDir, err)
	}
	entries, err := os.ReadDir(dropInDir)
	if err != nil {
		return fmt.Errorf("read configuration drop-in directory %s: %w", dropInDir, err)
	}
	paths := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, ".") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, ".orig") {
			continue
		}
		if strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml") {
			paths = append(paths, filepath.Join(dropInDir, name))
		}
	}
	sort.Strings(paths)
	for _, path := range paths {
		if err := logAppPathResolution(path); err != nil {
			return fmt.Errorf("resolve configuration drop-in %s: %w", path, err)
		}
		info, statErr := os.Lstat(path)
		if statErr != nil {
			return fmt.Errorf("inspect configuration drop-in %s: %w", path, statErr)
		}
		enforce := enforcePrivateFile
		if info.Mode()&os.ModeSymlink != 0 {
			enforce = enforceReadOnlyPrivateFile
		}
		if err := enforce(path); err != nil {
			return err
		}
		if err := mergeConfigFile(merged, path); err != nil {
			slog.Error("configuration drop-in could not be parsed", "path", path, "error", err)
			continue
		}
		slog.Info("loaded configuration drop-in", "path", path)
	}
	secretsPath := filepath.Join(root, "secrets.yml")
	if err := logAppPathResolution(secretsPath); err != nil {
		return fmt.Errorf("resolve secrets file %s: %w", secretsPath, err)
	}
	if _, err := os.Stat(secretsPath); errors.Is(err, os.ErrNotExist) {
		if err := writePrivateFile(secretsPath, []byte("# Credentials and other secret values.\n")); err != nil {
			return err
		}
	} else if err != nil {
		return fmt.Errorf("inspect secrets file %s: %w", secretsPath, err)
	}
	if err := enforcePrivateFile(secretsPath); err != nil {
		return err
	}
	if initialRun && os.Getenv("SMTP_PASSWORD") != "" {
		password := os.Getenv("SMTP_PASSWORD")
		if len(password) > 4096 {
			slog.Warn("initial SMTP password exceeds the supported length and was ignored", "key", "notify.email.smtp_password")
		} else if err := writeSecretValue(secretsPath, []string{"notify", "email", "smtp_password"}, password); err != nil {
			return fmt.Errorf("seed initial SMTP password: %w", err)
		}
	}
	secretValues := make(map[string]any)
	secretsErr := mergeConfigFile(secretValues, secretsPath)
	if secretsErr == nil {
		if err := migrateLetsEncryptDNSCredentials(root, merged); err != nil {
			return fmt.Errorf("migrate Let's Encrypt DNS credentials: %w", err)
		}
		if err := mergeConfigFile(secretValues, secretsPath); err != nil {
			secretsErr = err
		}
	}
	var securityEncryptionKey []byte
	if secretsErr == nil {
		if securityEncryptionKey, err = secretEncryptionKey(secretsPath, secretValues, true); err != nil {
			secretsErr = err
			slog.Error("security encryption key could not be loaded", "key", "security.encryption_key", "error", err)
		} else {
			versionValue := strings.TrimSpace(fmt.Sprint(nestedMap(secretValues, "security")["encryption_key_version"]))
			if versionValue == "<nil>" || versionValue == "" {
				versionValue = "1"
			}
			cfg.SecurityEncryptionKeyVersion, err = strconv.ParseUint(versionValue, 10, 64)
			if err != nil || cfg.SecurityEncryptionKeyVersion == 0 {
				secretsErr = errors.New("security.encryption_key_version is invalid")
			}
		}
	}
	if secretsErr == nil {
		if _, err := ReadBackupPassword(root); err != nil {
			slog.Error("backup encryption password could not be read", "key", "backup.encryption.password", "error", err)
		} else if err := mergeConfigFile(secretValues, secretsPath); err != nil {
			secretsErr = err
		}
	}
	serverSecrets, _ := secretValues["server"].(map[string]any)
	operatorToken := stringValue(serverSecrets["token"])
	delete(serverSecrets, "token")
	if secretsErr != nil {
		slog.Error("secrets file could not be parsed", "path", secretsPath, "error", secretsErr)
	} else {
		mergeMaps(merged, secretValues)
	}
	operatorTokenValid := validOperatorToken(operatorToken)
	if secretsErr != nil {
		cfg.SecretsUnreadable = true
	} else if operatorToken == "" {
		operatorToken, err = generateOperatorToken()
		if err != nil {
			return fmt.Errorf("generate operator token: %w", err)
		}
		if err := writeOperatorToken(secretsPath, operatorToken); err != nil {
			return fmt.Errorf("persist operator token: %w", err)
		}
		operatorTokenValid = true
		cfg.OperatorTokenGenerated = true
	}
	if secretsErr == nil {
		metrics := nestedMap(secretValues, "metrics")
		prometheus := nestedMap(metrics, "prometheus")
		grafana := nestedMap(metrics, "grafana")
		loki := nestedMap(metrics, "loki")
		lokiToken := nestedMap(loki, "token")
		for _, token := range []struct {
			value string
			path  []string
		}{
			{stringValue(prometheus["token"]), []string{"prometheus", "token"}},
			{stringValue(grafana["token"]), []string{"grafana", "token"}},
			{stringValue(lokiToken["pull"]), []string{"loki", "token", "pull"}},
		} {
			if token.value != "" {
				continue
			}
			generated, generateErr := generateMetricsToken()
			if generateErr != nil {
				return fmt.Errorf("generate metrics service token: %w", generateErr)
			}
			if persistErr := writeSecretValue(secretsPath, append([]string{"metrics"}, token.path...), generated); persistErr != nil {
				return fmt.Errorf("persist metrics service token: %w", persistErr)
			}
			setNestedString(secretValues, append([]string{"metrics"}, token.path...), generated)
		}
		mergeMaps(merged, secretValues)
	}
	applyFileConfig(cfg, merged, args)
	if policy, policyErr := ReadDisclosurePolicy(root); policyErr != nil {
		slog.Warn("disclosure policy layers could not be reloaded; retaining the initial configuration value", "key", "web.security.policy", "error", policyErr)
	} else {
		cfg.SecurityPolicy = policy
	}
	if cfg.SecretsUnreadable {
		cfg.ExternalAuthProviders = map[string]auth.ProviderFamily{
			"oidc": {Providers: []auth.ExternalProvider{}},
			"ldap": {Providers: []auth.ExternalProvider{}},
			"saml": {Providers: []auth.ExternalProvider{}},
		}
	} else {
		externalAuthProviders, authErr := ReadExternalProviders(root)
		if authErr != nil {
			return fmt.Errorf("load external authentication providers: %w", authErr)
		}
		cfg.ExternalAuthProviders = externalAuthProviders
	}
	if cfg.UpdateBranch == "devel" && cfg.UpdateAgentMinVersion != "" {
		return fmt.Errorf("update.agent_min_version must be empty when update.branch is devel")
	}
	cfg.SecurityEncryptionKey = append([]byte(nil), securityEncryptionKey...)
	if operatorTokenValid {
		cfg.OperatorToken = operatorToken
	} else if !cfg.SecretsUnreadable {
		cfg.OperatorTokenInvalid = true
		slog.Error("invalid operator token; operator authentication is disabled", "key", "server.token")
	}
	if !validListenAddress(cfg.Address) {
		if flagWasSetName(args, "address") {
			return fmt.Errorf("%w: address must be an IP address", ErrUsage)
		}
		slog.Warn("invalid configured server.address; using the dual-stack default")
		cfg.Address = "[::]"
	}
	if !validAdminPath(cfg.AdminPath) {
		slog.Warn("invalid configured server.admin_path; using administration")
		cfg.AdminPath = "administration"
	}
	cfg.BaseURL = strings.TrimSuffix(cfg.BaseURL, "/")
	if cfg.BaseURL == "" {
		cfg.BaseURL = "/"
	}
	if !validBaseURL(cfg.BaseURL) {
		slog.Warn("invalid configured server.baseurl; using /")
		cfg.BaseURL = "/"
	}
	if cfg.Port == "" || !validServerPort(cfg.Port) {
		if cfg.Port != "" && flagWasSetName(args, "port") {
			return fmt.Errorf("%w: port must be between 1 and 65535", ErrUsage)
		}
		if cfg.Port != "" {
			slog.Warn("invalid configured server.port; using a random port")
		}
		port, err := selectPort(cfg.Address)
		if err != nil {
			return fmt.Errorf("select listen port: %w", err)
		}
		cfg.Port = port
		server, _ := merged["server"].(map[string]any)
		if baseLoaded && (server == nil || scalarString(server["port"]) == "") {
			if err := setDefaultPort(basePath, port); err != nil {
				return fmt.Errorf("persist initial listen port: %w", err)
			}
		}
	}
	return nil
}

func logAppPathResolution(path string) error {
	target, linked, err := resolveAppPath(path)
	if err != nil {
		return err
	}
	if linked {
		slog.Info("resolved application path", "path", path, "target", target)
	}
	return nil
}

func configStringList(value any, fallback []string) []string {
	if value == nil {
		return fallback
	}
	if entries, ok := strictStringList(value); ok {
		return entries
	}
	return fallback
}

func configStringMap(value map[string]any) map[string][]string {
	result := make(map[string][]string, len(value))
	for key, raw := range value {
		if entries, ok := strictStringList(raw); ok {
			result[key] = entries
		}
	}
	return result
}

func generateOperatorToken() (string, error) {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	encoded := make([]byte, 0, 32)
	buffer := make([]byte, 64)
	for len(encoded) < 32 {
		if _, err := rand.Read(buffer); err != nil {
			return "", err
		}
		for _, value := range buffer {
			if value >= 248 {
				continue
			}
			encoded = append(encoded, alphabet[int(value)%len(alphabet)])
			if len(encoded) == 32 {
				break
			}
		}
	}
	return "adm_" + string(encoded), nil
}

func generateMetricsToken() (string, error) {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	encoded := make([]byte, 32)
	buffer := make([]byte, 64)
	for filled := 0; filled < len(encoded); {
		if _, err := rand.Read(buffer); err != nil {
			return "", err
		}
		for _, value := range buffer {
			if value >= 248 {
				continue
			}
			encoded[filled] = alphabet[int(value)%len(alphabet)]
			filled++
			if filled == len(encoded) {
				break
			}
		}
	}
	return "mtr_" + string(encoded), nil
}

func writeSecretValue(path string, keys []string, value string) error {
	contents, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(contents, &document); err != nil {
		return err
	}
	if len(document.Content) == 0 {
		document.Kind = yaml.DocumentNode
		document.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	node := document.Content[0]
	if node.Kind != yaml.MappingNode {
		return errors.New("secrets file root must be a mapping")
	}
	for _, key := range keys[:len(keys)-1] {
		child := mappingValue(node, key)
		if child == nil {
			child = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, child)
		}
		if child.Kind != yaml.MappingNode {
			return fmt.Errorf("secrets %s value must be a mapping", key)
		}
		node = child
	}
	key := keys[len(keys)-1]
	if child := mappingValue(node, key); child != nil {
		child.Kind = yaml.ScalarNode
		child.Tag = "!!str"
		child.Value = value
	} else {
		node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value})
	}
	return writeYAMLNode(path, &document)
}

func SaveSMTPPassword(configDir string, password *string) error {
	if configDir == "" {
		return errors.New("configuration directory is required")
	}
	path := filepath.Join(configDir, "secrets.yml")
	if password != nil && *password != "" {
		return writeSecretValue(path, []string{"notify", "email", "smtp_password"}, *password)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(contents, &document); err != nil {
		return err
	}
	if len(document.Content) == 0 {
		return nil
	}
	root := document.Content[0]
	notify := mappingValue(root, "notify")
	email := mappingValue(notify, "email")
	if email == nil {
		return nil
	}
	removeMappingValue(email, "smtp_password")
	return writeYAMLNode(path, &document)
}

func removeMappingValue(node *yaml.Node, key string) {
	if node == nil || node.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			node.Content = append(node.Content[:index], node.Content[index+2:]...)
			return
		}
	}
}

// SaveMetricsToken stores a replacement metrics credential in secrets.yml.
func SaveMetricsToken(configDir, service, value string) (string, error) {
	if configDir == "" {
		return "", errors.New("configuration directory is required")
	}
	var keys []string
	switch service {
	case "prometheus", "grafana":
		keys = []string{"metrics", service, "token"}
	case "loki":
		keys = []string{"metrics", "loki", "token", "pull"}
	default:
		return "", errors.New("unsupported metrics service")
	}
	if value == "" {
		var err error
		value, err = generateMetricsToken()
		if err != nil {
			return "", fmt.Errorf("generate metrics token: %w", err)
		}
	} else if !validMetricsToken(value) {
		return "", errors.New("metrics token must use the mtr_ prefix and contain 32 alphanumeric characters")
	}
	path := filepath.Join(configDir, "secrets.yml")
	if err := writeSecretValue(path, keys, value); err != nil {
		return "", fmt.Errorf("persist metrics token: %w", err)
	}
	return value, nil
}

func validMetricsToken(token string) bool {
	if len(token) != 36 || !strings.HasPrefix(token, "mtr_") {
		return false
	}
	for _, value := range token[4:] {
		if (value < '0' || value > '9') && (value < 'A' || value > 'Z') && (value < 'a' || value > 'z') {
			return false
		}
	}
	return true
}

func nestedMap(root map[string]any, keys ...string) map[string]any {
	var current any = root
	for _, key := range keys {
		values, _ := current.(map[string]any)
		current = values[key]
	}
	result, _ := current.(map[string]any)
	if result == nil {
		return map[string]any{}
	}
	return result
}

func setNestedString(root map[string]any, keys []string, value string) {
	current := root
	for _, key := range keys[:len(keys)-1] {
		next, _ := current[key].(map[string]any)
		if next == nil {
			next = map[string]any{}
			current[key] = next
		}
		current = next
	}
	current[keys[len(keys)-1]] = value
}

func validOperatorToken(token string) bool {
	if len(token) != 36 || !strings.HasPrefix(token, "adm_") {
		return false
	}
	for _, value := range token[4:] {
		switch {
		case value >= '0' && value <= '9', value >= 'A' && value <= 'Z', value >= 'a' && value <= 'z':
		default:
			return false
		}
	}
	return true
}

func writeOperatorToken(path, token string) error {
	contents, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(contents, &document); err != nil {
		return err
	}
	if len(document.Content) == 0 {
		document.Kind = yaml.DocumentNode
		document.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	root := document.Content[0]
	if root.Kind != yaml.MappingNode {
		return errors.New("secrets file root must be a mapping")
	}
	var server *yaml.Node
	for index := 0; index+1 < len(root.Content); index += 2 {
		if root.Content[index].Value == "server" {
			server = root.Content[index+1]
			break
		}
	}
	if server == nil {
		server = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "server"}, server)
	}
	if server.Kind != yaml.MappingNode {
		return errors.New("secrets server value must be a mapping")
	}
	for index := 0; index+1 < len(server.Content); index += 2 {
		if server.Content[index].Value == "token" {
			server.Content[index+1] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: token}
			return writeYAMLNode(path, &document)
		}
	}
	server.Content = append(server.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "token"}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: token})
	return writeYAMLNode(path, &document)
}

// RegenerateOperatorToken replaces the server-level operator credential in secrets.yml.
func RegenerateOperatorToken(configDir string) (string, error) {
	if configDir == "" {
		return "", errors.New("configuration directory is required")
	}
	token, err := generateOperatorToken()
	if err != nil {
		return "", fmt.Errorf("generate operator token: %w", err)
	}
	if err := writeOperatorToken(filepath.Join(configDir, "secrets.yml"), token); err != nil {
		return "", fmt.Errorf("persist operator token: %w", err)
	}
	return token, nil
}

func validPort(value string) bool {
	port, err := strconv.Atoi(value)
	return err == nil && port > 0 && port <= 65535
}

func validServerPort(value string) bool {
	ports := strings.Split(value, ",")
	if len(ports) < 1 || len(ports) > 2 {
		return false
	}
	for _, port := range ports {
		if strings.TrimSpace(port) != port || !validPort(port) {
			return false
		}
	}
	return len(ports) == 1 || ports[0] != ports[1]
}

func validListenAddress(value string) bool {
	address := strings.Trim(value, "[]")
	return net.ParseIP(address) != nil
}

func validAdminPath(value string) bool {
	if len(value) < 2 || len(value) > 32 || strings.HasPrefix(value, "-") || strings.HasSuffix(value, "-") {
		return false
	}
	for _, character := range value {
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
			return false
		}
	}
	_, reserved := reservedAdminPaths[value]
	return !reserved
}

// ValidAdminPath reports whether value is an allowed administrator URL path.
func ValidAdminPath(value string) bool { return validAdminPath(value) }

var reservedAdminPaths = map[string]struct{}{
	"about": {}, "api": {}, "assets": {}, "auth": {}, "contact": {}, "docs": {},
	"health": {}, "healthz": {}, "help": {}, "metrics": {}, "privacy": {},
	"preferences": {}, "security": {}, "static": {}, "terms": {}, "version": {},
	".well-known": {},
}

func validBaseURL(value string) bool {
	if value == "" || value == "/" {
		return true
	}
	if !strings.HasPrefix(value, "/") || strings.Contains(value, "//") || strings.ContainsAny(value, "?#\\") {
		return false
	}
	for _, segment := range strings.Split(strings.Trim(value, "/"), "/") {
		if segment == "." || segment == ".." || segment == "" {
			return false
		}
	}
	for _, character := range value[1:] {
		if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') && (character < '0' || character > '9') && character != '-' && character != '_' && character != '/' {
			return false
		}
	}
	return !strings.HasSuffix(value, "/")
}

func writeInitialConfig(path string) error {
	port, err := selectPort("[::]")
	if err != nil {
		return fmt.Errorf("select initial listen port: %w", err)
	}
	fqdn, err := os.Hostname()
	fqdn = hostnameOrEmpty(fqdn, err)
	contents := []byte(fmt.Sprintf("# Base configuration. Files in server.d/ override it, credentials are in secrets.yml; see docs/configuration.md.\nserver:\n  address: \"[::]\"\n  port: %s\n  mode: production\n  fqdn: %q\n  pid: true\n  daemonize: false\n  baseurl: /\ndns:\n  enabled: true\n  address: \"[::]\"\n  port: 53\ni2p:\n  enabled: %t\n", port, fqdn, IsApplicationContainer()) + `page:
  help:
    mcp: |
      Casanon is a self-hosted anonymity gateway. This MCP endpoint exposes API operations registered by the running server; it does not expose DNS, HTTP proxy, SOCKS5, or overlay listeners as MCP tools.

      Use ` + "`tools/list`" + ` to see the operations allowed by your token. Read-scoped tokens can inspect read operations; write and administrative operations require a token whose scope permits them.

      Example prompts:
      - Use ` + "`getServerHealthz`" + ` to check server health and explain any degraded checks.
      - Use ` + "`getServerHelpMcp`" + ` to inspect the MCP connection details and available read tools.
`)
	return writePrivateFile(path, contents)
}

func hostnameOrEmpty(hostname string, err error) string {
	if err != nil {
		return ""
	}
	return strings.TrimSpace(hostname)
}

func seedInitialI2PConfig(path string) error {
	value := IsApplicationContainer()
	if raw := strings.TrimSpace(os.Getenv("I2P_ENABLED")); raw != "" {
		parsed, ok := parseConfigBool(raw)
		if ok {
			value = parsed
		} else {
			slog.Warn("invalid initial I2P enabled setting; using the context default", "key", "i2p.enabled")
		}
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read initial server configuration: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(contents, &document); err != nil {
		return fmt.Errorf("parse initial server configuration: %w", err)
	}
	root := document.Content[0]
	i2p := mappingValue(root, "i2p")
	if i2p == nil {
		i2p = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "i2p"}, i2p)
	}
	node := mappingValue(i2p, "enabled")
	if node == nil {
		node = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "enabled"}
		i2p.Content = append(i2p.Content, node, &yaml.Node{})
	}
	for index := 0; index+1 < len(i2p.Content); index += 2 {
		if i2p.Content[index].Value == "enabled" {
			encoded := &yaml.Node{}
			if err := encoded.Encode(value); err != nil {
				return err
			}
			i2p.Content[index+1] = encoded
			break
		}
	}
	return writeYAMLNode(path, &document)
}

func seedInitialSMTPConfig(path string) error {
	values := map[string]string{}
	for key, envName := range map[string]string{
		"smtp_host": "SMTP_HOST", "smtp_username": "SMTP_USERNAME",
		"smtp_tls": "SMTP_TLS", "from_name": "SMTP_FROM_NAME", "from_email": "SMTP_FROM_EMAIL",
	} {
		if value := os.Getenv(envName); value != "" {
			valid := true
			switch key {
			case "smtp_host":
				valid = validSMTPHost(value)
			case "smtp_username":
				valid = len(value) <= 320 && !strings.ContainsAny(value, "\r\n\x00")
			case "from_name":
				valid = len(value) <= 320 && !strings.ContainsAny(value, "\r\n\x00")
			case "from_email":
				valid = validSMTPMailbox(value)
			}
			if valid {
				values[key] = value
			} else {
				slog.Warn("invalid initial SMTP setting; using default", "key", "notify.email."+key)
			}
		}
	}
	if value := os.Getenv("SMTP_PORT"); value != "" {
		port, err := strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 {
			slog.Warn("invalid initial SMTP port; using default", "key", "notify.email.smtp_port", "default", 587)
		} else {
			values["smtp_port"] = strconv.Itoa(port)
		}
	}
	if tlsMode, ok := values["smtp_tls"]; ok {
		tlsMode = strings.ToLower(strings.TrimSpace(tlsMode))
		switch tlsMode {
		case "auto", "starttls", "tls", "none":
			values["smtp_tls"] = tlsMode
		default:
			slog.Warn("invalid initial SMTP TLS mode; using default", "key", "notify.email.smtp_tls", "default", "auto")
			delete(values, "smtp_tls")
		}
	}
	if len(values) == 0 {
		return nil
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read initial server configuration: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(contents, &document); err != nil {
		return fmt.Errorf("parse initial server configuration: %w", err)
	}
	root := document.Content[0]
	notify := mappingValue(root, "notify")
	if notify == nil {
		notify = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "notify"}, notify)
	}
	email := mappingValue(notify, "email")
	if email == nil {
		email = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		notify.Content = append(notify.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "email"}, email)
	}
	for key, value := range values {
		email.Content = append(email.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value})
	}
	return writeYAMLNode(path, &document)
}

func selectPort(address string) (string, error) {
	for attempt := 0; attempt < 1000; attempt++ {
		number, err := rand.Int(rand.Reader, big.NewInt(1000))
		if err != nil {
			return "", err
		}
		port := 64000 + int(number.Int64())
		listener, err := net.Listen("tcp", net.JoinHostPort(strings.Trim(address, "[]"), strconv.Itoa(port)))
		if err != nil {
			continue
		}
		if err := listener.Close(); err != nil {
			return "", err
		}
		return strconv.Itoa(port), nil
	}
	return "", errors.New("no available port in the range 64000-64999")
}

func writePrivateFile(path string, contents []byte) error {
	target, _, err := resolveAppPath(path)
	if err != nil {
		return fmt.Errorf("resolve configuration target %s: %w", path, err)
	}
	directory := filepath.Dir(target)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create configuration target directory %s: %w", directory, err)
	}
	temp, err := os.CreateTemp(directory, ".config-*")
	if err != nil {
		return fmt.Errorf("create temporary configuration file for %s: %w", path, err)
	}
	tempName := temp.Name()
	defer func() { _ = os.Remove(tempName) }()
	if err := temp.Chmod(0600); err != nil {
		_ = temp.Close()
		return fmt.Errorf("secure temporary configuration file for %s: %w", path, err)
	}
	if _, err := temp.Write(contents); err != nil {
		_ = temp.Close()
		return fmt.Errorf("write configuration file %s: %w", path, err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("sync configuration file %s: %w", path, err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close configuration file %s: %w", path, err)
	}
	if err := os.Rename(tempName, target); err != nil {
		return fmt.Errorf("replace configuration file %s: %w", target, err)
	}
	return nil
}

func enforcePrivateFile(path string) error {
	return enforcePrivateFileMode(path, true)
}

func enforceReadOnlyPrivateFile(path string) error {
	return enforcePrivateFileMode(path, false)
}

func enforcePrivateFileMode(path string, mayChangeMode bool) error {
	target, linked, err := resolveAppPath(path)
	if err != nil {
		return fmt.Errorf("inspect private file %s: %w", path, err)
	}
	info, err := os.Stat(target)
	if err != nil {
		return fmt.Errorf("inspect private file target %s: %w", target, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("private configuration path %s is not a regular file", path)
	}
	if info.Mode().Perm() != 0600 {
		if mayChangeMode {
			if err := os.Chmod(target, 0600); err != nil {
				return fmt.Errorf("private configuration file %s has mode %04o and cannot be secured: %w", path, info.Mode().Perm(), err)
			}
			return nil
		}
		if info.Mode().Perm()&0077 != 0 {
			return fmt.Errorf("private configuration file %s has mode %04o and cannot be secured", path, info.Mode().Perm())
		}
		if linked {
			slog.Warn("read-only configuration file has a non-standard private mode", "path", path)
		}
	}
	return nil
}

func mergeConfigFile(destination map[string]any, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return err
	}
	var layer map[string]any
	if err := document.Decode(&layer); err != nil {
		return err
	}
	removeDuplicateConfigKeys(&document, layer, path, "")
	validateServerConfigKeys(layer, document, path)
	validateModeLayer(layer, &document, path)
	validatePathLayer(layer, &document, path)
	validateLimitLayer(layer, &document, path)
	validateProxyLayer(layer, &document, path)
	validateRobotsLayer(layer, &document, path)
	validateCORSLayer(layer, &document, path)
	validateAccessLogLayer(layer, &document, path)
	validateDNSLayer(layer, &document, path)
	validateUpdateLayer(layer, &document, path)
	validateSOCKSLayer(layer, &document, path)
	validateHTTPProxyLayer(layer, &document, path)
	mergeMaps(destination, layer)
	return nil
}

func ReadSecretValues(configDir string) ([]string, error) {
	values := make(map[string]any)
	if err := mergeConfigFile(values, filepath.Join(configDir, "secrets.yml")); err != nil {
		return nil, err
	}
	var secrets []string
	var collect func(any)
	collect = func(value any) {
		switch typed := value.(type) {
		case string:
			if typed != "" {
				secrets = append(secrets, typed)
			}
		case map[string]any:
			for _, nested := range typed {
				collect(nested)
			}
		case []any:
			for _, nested := range typed {
				collect(nested)
			}
		}
	}
	collect(values)
	return secrets, nil
}

func validateModeLayer(layer map[string]any, document *yaml.Node, filePath string) {
	server, ok := layer["server"].(map[string]any)
	if !ok {
		return
	}
	value, exists := server["mode"]
	if !exists || isEmptyValue(value) {
		delete(server, "mode")
		removeYAMLMappingKey(mappingValue(document, "server"), "mode")
		return
	}
	mode, ok := value.(string)
	if !ok || !validMode(mode) || mappingKeyCount(mappingValue(document, "server"), "mode") != 1 {
		modeNode := mappingValue(mappingValue(document, "server"), "mode")
		slog.Warn("invalid configuration value ignored", "file", filePath, "line", limitNodeLine(modeNode), "key", "server.mode")
		delete(server, "mode")
		removeYAMLMappingKey(mappingValue(document, "server"), "mode")
		return
	}
	server["mode"] = normalizeMode(mode)
}

func removeYAMLMappingKey(node *yaml.Node, key string) {
	if node == nil || node.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			node.Content = append(node.Content[:index], node.Content[index+2:]...)
			return
		}
	}
}

func validModeFlag(args []string) bool {
	for index, arg := range args {
		if strings.HasPrefix(arg, "--mode=") {
			return validMode(strings.TrimPrefix(arg, "--mode="))
		}
		if arg == "--mode" && index+1 < len(args) {
			return validMode(args[index+1])
		}
	}
	return false
}

func validModeEnvironment() bool {
	value := os.Getenv("MODE")
	return value != "" && validMode(value)
}

func validateServerConfigKeys(layer map[string]any, document yaml.Node, filePath string) {
	if len(document.Content) != 1 {
		return
	}
	validateServerConfigMap(layer, document.Content[0], "", filePath)
}

func validateServerConfigMap(values map[string]any, node *yaml.Node, prefix, filePath string) {
	if node == nil || node.Kind != yaml.MappingNode || values == nil {
		return
	}
	for index := 0; index+1 < len(node.Content); {
		keyNode, valueNode := node.Content[index], node.Content[index+1]
		if keyNode.Kind != yaml.ScalarNode || keyNode.Tag != "!!str" {
			index += 2
			continue
		}
		key := keyNode.Value
		fullKey := key
		if prefix != "" {
			fullKey = prefix + "." + key
		}
		if isKnownServerConfigKey(fullKey) {
			index += 2
			continue
		}
		if hasServerConfigKeyPrefix(fullKey) && valueNode.Kind == yaml.MappingNode {
			children, _ := values[key].(map[string]any)
			validateServerConfigMap(children, valueNode, fullKey, filePath)
			index += 2
			continue
		}
		slog.Warn("unknown configuration key ignored", "file", filePath, "line", keyNode.Line, "key", fullKey)
		delete(values, key)
		node.Content = append(node.Content[:index], node.Content[index+2:]...)
	}
}

func isKnownServerConfigKey(path string) bool {
	if _, known := serverConfigKeyCatalogue[path]; known {
		return true
	}
	if _, known := projectConfigKeyCatalogue[path]; known {
		return true
	}
	for _, pattern := range serverConfigKeyPatterns {
		if serverConfigPathMatches(path, pattern) {
			return true
		}
	}
	return false
}

func hasServerConfigKeyPrefix(path string) bool {
	for key := range serverConfigKeyCatalogue {
		if strings.HasPrefix(key, path+".") {
			return true
		}
	}
	for key := range projectConfigKeyCatalogue {
		if strings.HasPrefix(key, path+".") {
			return true
		}
	}
	for _, pattern := range serverConfigKeyPatterns {
		if serverConfigPatternHasPrefix(path, pattern) {
			return true
		}
	}
	return false
}

func serverConfigPathMatches(path, pattern string) bool {
	pathParts := strings.Split(path, ".")
	patternParts := strings.Split(pattern, ".")
	if len(pathParts) != len(patternParts) {
		return false
	}
	for index, patternPart := range patternParts {
		if !serverConfigSegmentMatches(pathParts[index], patternPart) {
			return false
		}
	}
	return true
}

func serverConfigPatternHasPrefix(path, pattern string) bool {
	pathParts := strings.Split(path, ".")
	patternParts := strings.Split(pattern, ".")
	if len(pathParts) >= len(patternParts) {
		return false
	}
	for index, pathPart := range pathParts {
		if !serverConfigSegmentMatches(pathPart, patternParts[index]) {
			return false
		}
	}
	return true
}

func serverConfigSegmentMatches(value, pattern string) bool {
	if pattern == "*" {
		return value != ""
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(value, strings.TrimSuffix(pattern, "*"))
	}
	return value == pattern
}

func validateUpdateLayer(layer map[string]any, document *yaml.Node, filePath string) {
	updateNode := mappingValue(document, "update")
	if updateNode != nil && updateNode.Kind == yaml.MappingNode {
		updateValues, _ := layer["update"].(map[string]any)
		seen := make(map[string]struct{})
		for index := 0; index+1 < len(updateNode.Content); index += 2 {
			keyNode := updateNode.Content[index]
			if keyNode.Kind != yaml.ScalarNode || keyNode.Tag != "!!str" {
				continue
			}
			key := "update." + keyNode.Value
			if _, known := defaultUpdateSettings[key]; known {
				continue
			}
			if _, duplicate := seen[key]; duplicate {
				seen[key] = struct{}{}
				continue
			}
			seen[key] = struct{}{}
			if mappingKeyCount(updateNode, keyNode.Value) > 1 {
				if _, exists := updateValues[keyNode.Value]; exists {
					slog.Warn("invalid configuration value ignored", "file", filePath, "line", keyNode.Line, "key", key)
					delete(updateValues, keyNode.Value)
				}
				continue
			}
			slog.Warn("unknown configuration key ignored", "file", filePath, "line", keyNode.Line, "key", key)
			delete(updateValues, keyNode.Value)
		}
	}
	for key := range defaultUpdateSettings {
		node, duplicate := rateLimitSettingNode(document, key)
		if node == nil {
			continue
		}
		raw := settingValue(layer, key)
		if raw == nil {
			deleteSettingValue(layer, key)
			continue
		}
		if duplicate {
			slog.Warn("invalid configuration value ignored", "file", filePath, "line", limitNodeLine(node), "key", key)
			deleteSettingValue(layer, key)
			continue
		}
		if _, valid := parseUpdateSetting(key, raw); !valid {
			slog.Warn("invalid configuration value ignored", "file", filePath, "line", limitNodeLine(node), "key", key)
			deleteSettingValue(layer, key)
		}
	}
}

func deleteSettingValue(values map[string]any, key string) {
	parts := strings.Split(key, ".")
	current := values
	for _, part := range parts[:len(parts)-1] {
		current, _ = current[part].(map[string]any)
		if current == nil {
			return
		}
	}
	delete(current, parts[len(parts)-1])
}

func removeDuplicateConfigKeys(node *yaml.Node, values map[string]any, filePath, parentKey string) {
	if node == nil {
		return
	}
	if node.Kind == yaml.DocumentNode {
		if len(node.Content) == 1 {
			removeDuplicateConfigKeys(node.Content[0], values, filePath, parentKey)
		}
		return
	}
	if node.Kind != yaml.MappingNode || values == nil {
		return
	}
	counts := make(map[string]int, len(node.Content)/2)
	for index := 0; index+1 < len(node.Content); index += 2 {
		key := node.Content[index]
		if key.Kind == yaml.ScalarNode && key.Tag == "!!str" {
			counts[key.Value]++
		}
	}
	seenDuplicates := make(map[string]struct{})
	for index := 0; index+1 < len(node.Content); {
		keyNode, valueNode := node.Content[index], node.Content[index+1]
		if keyNode.Kind != yaml.ScalarNode || keyNode.Tag != "!!str" {
			index += 2
			continue
		}
		key := keyNode.Value
		fullKey := key
		if parentKey != "" {
			fullKey = parentKey + "." + key
		}
		if counts[key] > 1 {
			if _, warned := seenDuplicates[key]; !warned {
				slog.Warn("duplicate configuration key ignored", "file", filePath, "line", keyNode.Line, "key", fullKey)
				seenDuplicates[key] = struct{}{}
			}
			delete(values, key)
			node.Content = append(node.Content[:index], node.Content[index+2:]...)
			continue
		}
		child, ok := values[key].(map[string]any)
		if ok {
			removeDuplicateConfigKeys(valueNode, child, filePath, fullKey)
		}
		index += 2
	}
}

func validateHTTPProxyLayer(layer map[string]any, document *yaml.Node, filePath string) {
	section := "http_proxy"
	rawSection, exists := layer[section]
	if !exists {
		return
	}
	values, ok := rawSection.(map[string]any)
	if !ok {
		slog.Warn("invalid HTTP proxy configuration ignored", "file", filePath, "line", limitNodeLine(mappingValue(document, section)), "key", section)
		delete(layer, section)
		return
	}
	node := mappingValue(document, section)
	if mappingKeyCount(document, section) > 1 {
		slog.Warn("duplicate HTTP proxy configuration ignored", "file", filePath, "line", limitNodeLine(node), "key", section)
		delete(layer, section)
		return
	}
	if raw, exists := values["enabled"]; exists {
		if _, valid := parseConfigBool(raw); !valid || mappingKeyCount(node, "enabled") != 1 {
			slog.Warn("invalid HTTP proxy enabled setting ignored", "file", filePath, "line", limitNodeLine(mappingValue(node, "enabled")), "key", "http_proxy.enabled")
			delete(values, "enabled")
		}
	}
	if address, exists := values["address"]; exists {
		text, valid := address.(string)
		if !valid || !validListenAddress(text) || mappingKeyCount(node, "address") != 1 {
			slog.Warn("invalid HTTP proxy listen address ignored", "file", filePath, "line", limitNodeLine(mappingValue(node, "address")), "key", "http_proxy.address")
			delete(values, "address")
		}
	}
	if port, exists := values["port"]; exists {
		if !validPort(scalarString(port)) || mappingKeyCount(node, "port") != 1 {
			slog.Warn("invalid HTTP proxy listen port ignored", "file", filePath, "line", limitNodeLine(mappingValue(node, "port")), "key", "http_proxy.port")
			delete(values, "port")
		}
	}
	if raw, exists := values["allowed_sources"]; exists {
		entries, listValid := strictStringList(raw)
		_, rangeErr := resolverdns.ParseSourceRanges(entries)
		if !listValid || rangeErr != nil || mappingKeyCount(node, "allowed_sources") != 1 {
			slog.Warn("invalid HTTP proxy source range list ignored", "file", filePath, "line", limitNodeLine(mappingValue(node, "allowed_sources")), "key", "http_proxy.allowed_sources")
			delete(values, "allowed_sources")
		}
	}
}

func validateSOCKSLayer(layer map[string]any, document *yaml.Node, filePath string) {
	section := "socks"
	rawSection, exists := layer[section]
	if !exists {
		return
	}
	values, ok := rawSection.(map[string]any)
	if !ok {
		slog.Warn("invalid SOCKS configuration ignored", "file", filePath, "line", limitNodeLine(mappingValue(document, section)), "key", section)
		delete(layer, section)
		return
	}
	node := mappingValue(document, section)
	if mappingKeyCount(document, section) > 1 {
		slog.Warn("duplicate SOCKS configuration ignored", "file", filePath, "line", limitNodeLine(node), "key", section)
		delete(layer, section)
		return
	}
	if raw, exists := values["enabled"]; exists {
		if _, valid := parseConfigBool(raw); !valid || mappingKeyCount(node, "enabled") != 1 {
			slog.Warn("invalid SOCKS enabled setting ignored", "file", filePath, "line", limitNodeLine(mappingValue(node, "enabled")), "key", "socks.enabled")
			delete(values, "enabled")
		}
	}
	if address, exists := values["address"]; exists {
		text, valid := address.(string)
		if !valid || !validListenAddress(text) || mappingKeyCount(node, "address") != 1 {
			slog.Warn("invalid SOCKS listen address ignored", "file", filePath, "line", limitNodeLine(mappingValue(node, "address")), "key", "socks.address")
			delete(values, "address")
		}
	}
	if port, exists := values["port"]; exists {
		if !validPort(scalarString(port)) || mappingKeyCount(node, "port") != 1 {
			slog.Warn("invalid SOCKS listen port ignored", "file", filePath, "line", limitNodeLine(mappingValue(node, "port")), "key", "socks.port")
			delete(values, "port")
		}
	}
	raw, exists := values["allowed_sources"]
	if !exists {
		return
	}
	entries, listValid := strictStringList(raw)
	_, rangeErr := resolverdns.ParseSourceRanges(entries)
	if !listValid || rangeErr != nil || mappingKeyCount(node, "allowed_sources") != 1 {
		slog.Warn("invalid source range list ignored", "file", filePath, "line", limitNodeLine(mappingValue(node, "allowed_sources")), "key", "socks.allowed_sources")
		delete(values, "allowed_sources")
	}
}

func validateCORSLayer(layer map[string]any, document *yaml.Node, path string) {
	web, ok := layer["web"].(map[string]any)
	if !ok {
		return
	}
	value, exists := web["cors"]
	if !exists {
		return
	}
	text, valid := value.(string)
	if valid && validCORSPolicy(text) && mappingKeyCount(mappingValue(document, "web"), "cors") == 1 {
		return
	}
	slog.Warn("invalid CORS policy ignored", "file", path, "line", limitNodeLine(mappingValue(mappingValue(document, "web"), "cors")), "key", "web.cors")
	delete(web, "cors")
}

func validateRobotsLayer(layer map[string]any, document *yaml.Node, path string) {
	webValue, exists := layer["web"]
	if !exists {
		return
	}
	web, ok := webValue.(map[string]any)
	if !ok {
		slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(mappingValue(document, "web")), "key", "web")
		delete(layer, "web")
		return
	}
	robotsValue, exists := web["robots"]
	if !exists {
		return
	}
	robots, ok := robotsValue.(map[string]any)
	if !ok {
		slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(mappingValue(mappingValue(document, "web"), "robots")), "key", "web.robots")
		delete(web, "robots")
		return
	}
	robotsNode := mappingValue(mappingValue(document, "web"), "robots")
	for _, key := range []string{"allow", "deny"} {
		value, present := robots[key]
		if !present || validPathList(value) && mappingKeyCount(robotsNode, key) == 1 {
			continue
		}
		slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(mappingValue(robotsNode, key)), "key", "web.robots."+key)
		delete(robots, key)
	}
}

func validateAccessLogLayer(layer map[string]any, document *yaml.Node, path string) {
	logValue, exists := layer["log"]
	if !exists {
		return
	}
	logConfig, ok := logValue.(map[string]any)
	if !ok {
		slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(mappingValue(document, "log")), "key", "log")
		delete(layer, "log")
		return
	}
	accessValue, exists := logConfig["access"]
	if exists {
		access, valid := accessValue.(map[string]any)
		if !valid {
			slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(mappingValue(mappingValue(document, "log"), "access")), "key", "log.access")
			delete(logConfig, "access")
		} else {
			accessNode := mappingValue(mappingValue(document, "log"), "access")
			if value, present := access["type"]; present {
				text, valid := value.(string)
				if isEmptyValue(value) {
					delete(access, "type")
				} else if mappingKeyCount(accessNode, "type") > 1 || !valid || !validAccessLogType(text) {
					slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(mappingValue(accessNode, "type")), "key", "log.access.type")
					delete(access, "type")
				} else {
					access["type"] = strings.ToLower(strings.TrimSpace(text))
				}
			}
			if value, present := access["file"]; present {
				text, valid := value.(string)
				if isEmptyValue(value) {
					delete(access, "file")
				} else if mappingKeyCount(accessNode, "file") > 1 || !valid || !validLogFileName(text) {
					slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(mappingValue(accessNode, "file")), "key", "log.access.file")
					delete(access, "file")
				}
			}
		}
	}
	if value, present := logConfig["custom"]; present {
		if isEmptyValue(value) {
			delete(logConfig, "custom")
		} else if _, valid := value.(string); !valid || mappingKeyCount(mappingValue(document, "log"), "custom") > 1 {
			slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(mappingValue(mappingValue(document, "log"), "custom")), "key", "log.custom")
			delete(logConfig, "custom")
		}
	}
}

func validateDNSLayer(layer map[string]any, document *yaml.Node, filePath string) {
	raw, exists := layer["dns"]
	if !exists {
		return
	}
	node := mappingValue(document, "dns")
	if mappingKeyCount(document, "dns") > 1 {
		slog.Warn("invalid configuration value ignored", "file", filePath, "line", limitNodeLine(node), "key", "dns")
		delete(layer, "dns")
		return
	}
	dnsConfig, ok := raw.(map[string]any)
	if !ok {
		if !isEmptyValue(raw) {
			slog.Warn("invalid configuration value ignored", "file", filePath, "line", limitNodeLine(node), "key", "dns")
		}
		delete(layer, "dns")
		return
	}
	for key, value := range dnsConfig {
		keyNode := mappingValue(node, key)
		valid := mappingKeyCount(node, key) == 1
		switch key {
		case "enabled":
			_, validValue := parseConfigBool(value)
			valid = valid && validValue
		case "address":
			text, isString := value.(string)
			valid = valid && isString && validListenAddress(text)
		case "port":
			valid = valid && validPort(scalarString(value))
		case "allowed_sources":
			entries, listValid := strictStringList(value)
			_, rangeErr := resolverdns.ParseSourceRanges(entries)
			valid = valid && listValid && rangeErr == nil
		default:
			if mappingKeyCount(node, key) != 1 {
				valid = false
			} else {
				slog.Warn("unknown DNS configuration key ignored", "file", filePath, "line", limitNodeLine(keyNode), "key", "dns."+key)
				delete(dnsConfig, key)
				continue
			}
		}
		if !valid {
			slog.Warn("invalid DNS configuration value ignored", "file", filePath, "line", limitNodeLine(keyNode), "key", "dns."+key)
			delete(dnsConfig, key)
		}
	}
}

func validAccessLogType(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "apache", "nginx", "json", "custom":
		return true
	default:
		return false
	}
}

func validLogFileName(value string) bool {
	return value != "" && value != "." && value != ".." && filepath.Base(value) == value && !strings.ContainsAny(value, "/\\") && !strings.ContainsAny(value, "\x00\r\n")
}

func validateProxyLayer(layer map[string]any, document *yaml.Node, path string) {
	proxyValue, exists := layer["proxy"]
	if !exists {
		return
	}
	if isEmptyValue(proxyValue) {
		delete(layer, "proxy")
		return
	}
	if mappingKeyCount(document, "proxy") > 1 {
		slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(mappingValue(document, "proxy")), "key", "proxy")
		delete(layer, "proxy")
		return
	}
	proxy, ok := proxyValue.(map[string]any)
	if !ok {
		slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(mappingValue(document, "proxy")), "key", "proxy")
		delete(layer, "proxy")
		return
	}
	proxyNode := mappingValue(document, "proxy")
	if rawHeader, exists := proxy["ip_header"]; exists {
		headerNode := mappingValue(proxyNode, "ip_header")
		if mappingKeyCount(proxyNode, "ip_header") > 1 {
			slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(headerNode), "key", "proxy.ip_header")
			delete(proxy, "ip_header")
		} else if text, valid := rawHeader.(string); !valid || !validProxyIPHeader(text) {
			slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(headerNode), "key", "proxy.ip_header")
			delete(proxy, "ip_header")
		} else {
			proxy["ip_header"] = strings.ToLower(strings.TrimSpace(text))
		}
	}
	raw, exists := proxy["trusted"]
	if !exists {
		return
	}
	trustedNode := mappingValue(proxyNode, "trusted")
	if mappingKeyCount(proxyNode, "trusted") > 1 {
		slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(trustedNode), "key", "proxy.trusted")
		delete(proxy, "trusted")
		return
	}
	if isEmptyValue(raw) {
		delete(proxy, "trusted")
		return
	}
	entries, err := normalizeTrustedProxies(raw)
	if err != nil {
		slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(trustedNode), "key", "proxy.trusted")
		delete(proxy, "trusted")
		return
	}
	if len(entries) == 0 {
		delete(proxy, "trusted")
		return
	}
	values := make([]any, len(entries))
	for index, entry := range entries {
		values[index] = entry
	}
	proxy["trusted"] = values
}

func normalizeTrustedProxies(value any) ([]string, error) {
	entries, ok := value.([]any)
	if stringEntries, isStrings := value.([]string); isStrings {
		entries = make([]any, len(stringEntries))
		for index, entry := range stringEntries {
			entries[index] = entry
		}
		ok = true
	}
	if !ok {
		return nil, errors.New("trusted proxies must be a list")
	}
	if len(entries) > 256 {
		return nil, errors.New("trusted proxy list exceeds 256 entries")
	}
	normalized := make([]string, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		text, ok := entry.(string)
		if !ok || strings.TrimSpace(text) != text || text == "" {
			return nil, errors.New("trusted proxy entries must be IP addresses or CIDRs")
		}
		canonical := ""
		if address, err := netip.ParseAddr(text); err == nil {
			canonical = address.WithZone("").Unmap().String()
		} else if prefix, err := netip.ParsePrefix(text); err == nil {
			address := prefix.Addr().WithZone("").Unmap()
			bits := prefix.Bits()
			if prefix.Addr().Is4In6() {
				if bits < 96 {
					return nil, errors.New("IPv4-mapped proxy CIDRs must be /96 or narrower")
				}
				bits -= 96
			}
			canonical = netip.PrefixFrom(address, bits).Masked().String()
		} else if validTrustedProxyDNSName(text) {
			canonical = strings.ToLower(strings.TrimSuffix(text, "."))
		} else {
			return nil, errors.New("trusted proxy entries must be IP addresses, CIDRs, or DNS names")
		}
		if _, duplicate := seen[canonical]; duplicate {
			continue
		}
		seen[canonical] = struct{}{}
		normalized = append(normalized, canonical)
	}
	return normalized, nil
}

func validProxyIPHeader(value string) bool {
	value = strings.TrimSpace(value)
	if strings.EqualFold(value, "auto") {
		return true
	}
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	for _, character := range value {
		switch {
		case character >= 'a' && character <= 'z':
		case character >= 'A' && character <= 'Z':
		case character >= '0' && character <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", character):
		default:
			return false
		}
	}
	return true
}

func ValidProxyIPHeader(value string) bool {
	return validProxyIPHeader(value)
}

func NormalizeTrustedProxies(value any) ([]string, error) {
	return normalizeTrustedProxies(value)
}

func validTrustedProxyDNSName(value string) bool {
	name := strings.TrimSuffix(value, ".")
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') && (character < '0' || character > '9') && character != '-' {
				return false
			}
		}
	}
	return true
}

func validatePathLayer(layer map[string]any, document *yaml.Node, filePath string) {
	for _, setting := range []struct {
		section string
		key     string
	}{
		{section: "data", key: "dir"},
		{section: "cache", key: "dir"},
		{section: "log", key: "dir"},
		{section: "backup", key: "dir"},
	} {
		values, ok := layer[setting.section].(map[string]any)
		if !ok {
			continue
		}
		value, exists := values[setting.key]
		if !exists || value == "" {
			continue
		}
		sectionNode := mappingValue(document, setting.section)
		line := limitNodeLine(mappingValue(sectionNode, setting.key))
		if mappingKeyCount(sectionNode, setting.key) > 1 {
			slog.Warn("invalid configuration value ignored", "file", filePath, "line", line, "key", setting.section+"."+setting.key)
			delete(values, setting.key)
			continue
		}
		textValue, isString := value.(string)
		safe, err := SafeDirPath(textValue)
		if !isString || err != nil {
			slog.Warn("invalid configuration value ignored", "file", filePath, "line", line, "key", setting.section+"."+setting.key)
			delete(values, setting.key)
			continue
		}
		values[setting.key] = safe
	}
}

func validateLimitLayer(layer map[string]any, document *yaml.Node, path string) {
	raw, exists := layer["limit"]
	if !exists {
		return
	}
	root := document
	if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		root = root.Content[0]
	}
	limitNode := mappingValue(root, "limit")
	if mappingKeyCount(root, "limit") > 1 {
		line := 1
		if limitNode != nil {
			line = limitNode.Line
		}
		slog.Warn("invalid configuration value ignored", "file", path, "line", line, "key", "limit")
		delete(layer, "limit")
		return
	}
	limits, ok := raw.(map[string]any)
	if limitNode == nil || limitNode.Kind != yaml.MappingNode {
		if !isEmptyValue(raw) {
			slog.Warn("invalid configuration value ignored", "file", path, "line", limitNodeLine(limitNode), "key", "limit")
		}
		delete(layer, "limit")
		return
	}
	if !ok {
		delete(layer, "limit")
		return
	}
	if len(limits) == 0 {
		delete(layer, "limit")
		return
	}
	counts := make(map[string]int)
	for index := 0; index+1 < len(limitNode.Content); index += 2 {
		counts[limitNode.Content[index].Value]++
	}

	for _, key := range []string{"max_active_requests", "max_body_size", "read_timeout", "write_timeout", "idle_timeout"} {
		value, exists := limits[key]
		if !exists {
			continue
		}
		node := mappingValue(limitNode, key)
		if isEmptyValue(value) {
			delete(limits, key)
			continue
		}
		valid := false
		switch key {
		case "max_active_requests":
			number, err := strconv.Atoi(scalarString(value))
			valid = err == nil && number >= 1 && number <= 65536
		case "max_body_size":
			_, err := parseSize(value)
			valid = err == nil
		default:
			text, isString := value.(string)
			duration, err := time.ParseDuration(text)
			valid = isString && err == nil && duration > 0
		}
		if counts[key] > 1 || !valid {
			line := 1
			if node != nil {
				line = node.Line
			}
			slog.Warn("invalid configuration value ignored", "file", path, "line", line, "key", "limit."+key)
			delete(limits, key)
		}
	}
}

func mappingKeyCount(node *yaml.Node, key string) int {
	if node != nil && node.Kind == yaml.DocumentNode && len(node.Content) > 0 {
		node = node.Content[0]
	}
	if node == nil || node.Kind != yaml.MappingNode {
		return 0
	}
	count := 0
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			count++
		}
	}
	return count
}

func limitNodeLine(node *yaml.Node) int {
	if node == nil {
		return 1
	}
	return node.Line
}

func mappingValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil {
		return nil
	}
	if node.Kind == yaml.DocumentNode && len(node.Content) > 0 {
		node = node.Content[0]
	}
	if node.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			return node.Content[index+1]
		}
	}
	return nil
}

func isEmptyValue(value any) bool {
	switch typed := value.(type) {
	case nil:
		return true
	case string:
		return typed == ""
	case []any:
		return len(typed) == 0
	case map[string]any:
		return len(typed) == 0
	default:
		return false
	}
}

func parseSize(value any) (int64, error) {
	text, ok := value.(string)
	if !ok {
		return 0, errors.New("size must include a unit")
	}
	text = strings.TrimSpace(text)
	index := 0
	for index < len(text) && text[index] >= '0' && text[index] <= '9' {
		index++
	}
	if index == 0 || index == len(text) {
		return 0, errors.New("size must include a positive value and unit")
	}
	amount, err := strconv.ParseUint(text[:index], 10, 64)
	if err != nil || amount == 0 {
		return 0, errors.New("size must be a positive integer")
	}
	unit := strings.ToUpper(text[index:])
	multipliers := map[string]uint64{
		"B": 1, "KB": 1000, "MB": 1000 * 1000, "GB": 1000 * 1000 * 1000, "TB": 1000 * 1000 * 1000 * 1000,
		"KIB": 1 << 10, "MIB": 1 << 20, "GIB": 1 << 30, "TIB": 1 << 40,
	}
	multiplier, ok := multipliers[unit]
	if !ok || amount > uint64(^uint64(0)>>1)/multiplier {
		return 0, errors.New("unsupported or out-of-range size")
	}
	return int64(amount * multiplier), nil
}

func parseTokenDuration(value any) (time.Duration, error) {
	text := strings.TrimSpace(scalarString(value))
	if text == "" {
		return 0, errors.New("duration is empty")
	}
	if text == "0" {
		return 0, nil
	}
	if strings.HasSuffix(text, "d") {
		days, err := strconv.ParseInt(strings.TrimSuffix(text, "d"), 10, 64)
		if err != nil || days < 1 || days > int64((1<<63-1)/int64(24*time.Hour)) {
			return 0, errors.New("duration is invalid")
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	duration, err := time.ParseDuration(text)
	if err != nil || duration < 0 {
		return 0, errors.New("duration is invalid")
	}
	return duration, nil
}

func parseConfigBool(value any) (bool, bool) {
	switch typed := value.(type) {
	case bool:
		return typed, true
	case string:
		parsed, err := ParseBool(typed, false)
		return parsed, err == nil
	case int:
		if typed == 0 || typed == 1 {
			return typed == 1, true
		}
	case int64:
		if typed == 0 || typed == 1 {
			return typed == 1, true
		}
	}
	return false, false
}

func mergeMaps(destination, source map[string]any) {
	for key, value := range source {
		newMap, isMap := value.(map[string]any)
		if !isMap {
			destination[key] = value
			continue
		}
		oldMap, ok := destination[key].(map[string]any)
		if !ok {
			oldMap = make(map[string]any)
		}
		mergeMaps(oldMap, newMap)
		destination[key] = oldMap
	}
}

func applyFileConfig(cfg *ServerConfig, values map[string]any, args []string) {
	for key, value := range defaultUpdateSettings {
		if raw := settingValue(values, key); raw != nil {
			parsed, valid := parseUpdateSetting(key, raw)
			if valid {
				switch key {
				case "update.branch":
					cfg.UpdateBranch = parsed.(string)
				case "update.auto_install":
					cfg.UpdateAutoInstall = parsed.(bool)
				case "update.defer_days":
					cfg.UpdateDeferDays = parsed.(int)
				case "update.cli_min_version":
					cfg.UpdateCLIMinVersion = parsed.(string)
				case "update.agent_min_version":
					cfg.UpdateAgentMinVersion = parsed.(string)
				}
			}
		} else {
			switch key {
			case "update.branch":
				cfg.UpdateBranch = value.(string)
			case "update.auto_install":
				cfg.UpdateAutoInstall = value.(bool)
			case "update.defer_days":
				cfg.UpdateDeferDays = value.(int)
			case "update.cli_min_version":
				cfg.UpdateCLIMinVersion = value.(string)
			case "update.agent_min_version":
				cfg.UpdateAgentMinVersion = value.(string)
			}
		}
	}
	security := nestedMap(values, "security")
	if raw, exists := security["blocklists"]; exists {
		applyBlocklistSettings(cfg, raw)
	}
	if raw, exists := security["allowlist"]; exists {
		entries, valid := parseAllowlistEntries(raw)
		if !valid {
			slog.Warn("invalid security allowlist; ignoring configured entries", "key", "security.allowlist")
		} else {
			normalized := allowlist.NormalizeConfig(entries)
			cfg.SecurityAllowlist = normalized.Entries
			if normalized.Skipped > 0 || normalized.Duplicates > 0 {
				slog.Warn("invalid or duplicate security allowlist entries were skipped", "key", "security.allowlist", "skipped", normalized.Skipped, "duplicates", normalized.Duplicates)
			}
		}
	}
	webUI := nestedMap(values, "web", "ui")
	if accent, ok := webUI["accent"].(string); ok {
		if accent == "" || validHexColor(accent) {
			cfg.WebUIAccent = accent
		} else {
			slog.Warn("invalid UI accent ignored; using the built-in palette", "key", "web.ui.accent")
		}
	}
	webSecurity := nestedMap(values, "web", "security")
	if raw, exists := webSecurity["policy"]; exists {
		if settingIsUsable("web.security.policy", raw) {
			cfg.SecurityPolicy = raw.(string)
		} else {
			slog.Warn("invalid disclosure policy ignored; using the built-in default", "key", "web.security.policy")
		}
	}
	webNotifications := nestedMap(nestedMap(values, "notify"), "webui")
	if raw, exists := webNotifications["position"]; exists {
		if settingIsUsable("notify.webui.position", raw) {
			cfg.ToastPosition = scalarString(raw)
		} else {
			slog.Warn("invalid notification position; using default", "key", "notify.webui.position", "default", "top-right")
		}
	}
	if raw, exists := webNotifications["duration"]; exists {
		if settingIsUsable("notify.webui.duration", raw) {
			cfg.ToastDuration, _ = strconv.Atoi(scalarString(raw))
		} else {
			slog.Warn("invalid notification duration; using default", "key", "notify.webui.duration", "default", 3)
		}
	}
	if raw, exists := webNotifications["warning_duration"]; exists {
		if settingIsUsable("notify.webui.warning_duration", raw) {
			cfg.ToastWarningDuration, _ = strconv.Atoi(scalarString(raw))
		} else {
			slog.Warn("invalid warning notification duration; using default", "key", "notify.webui.warning_duration", "default", 5)
		}
	}
	email := nestedMap(nestedMap(values, "notify"), "email")
	if value, ok := email["smtp_host"].(string); ok {
		if validSMTPHost(value) {
			cfg.SMTPHost = strings.TrimSpace(value)
		} else {
			slog.Warn("invalid SMTP host; using automatic detection", "key", "notify.email.smtp_host")
		}
	}
	if value, ok := email["smtp_port"]; ok {
		port, err := strconv.Atoi(scalarString(value))
		if err == nil && port >= 1 && port <= 65535 {
			cfg.SMTPPort = port
		} else {
			slog.Warn("invalid SMTP port; using default", "key", "notify.email.smtp_port", "default", 587)
		}
	}
	if value, ok := email["smtp_username"].(string); ok {
		if len(value) <= 320 && !strings.ContainsAny(value, "\r\n\x00") {
			cfg.SMTPUsername = value
		} else {
			slog.Warn("invalid SMTP username; using default", "key", "notify.email.smtp_username")
		}
	}
	if value, ok := email["smtp_password"].(string); ok {
		if len(value) <= 4096 {
			cfg.SMTPPassword = value
		} else {
			slog.Warn("SMTP password exceeds the supported length and was ignored", "key", "notify.email.smtp_password")
		}
	}
	if value, ok := email["smtp_tls"].(string); ok {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "auto", "starttls", "tls", "none":
			cfg.SMTPTLS = strings.ToLower(strings.TrimSpace(value))
		default:
			slog.Warn("invalid SMTP TLS mode; using default", "key", "notify.email.smtp_tls", "default", "auto")
		}
	}
	if value, ok := email["from_name"].(string); ok {
		if len(value) <= 320 && !strings.ContainsAny(value, "\r\n\x00") {
			cfg.SMTPFromName = value
		} else {
			slog.Warn("invalid SMTP sender name; using application default", "key", "notify.email.from_name")
		}
	}
	if value, ok := email["from_email"].(string); ok {
		if value == "" || validSMTPMailbox(value) {
			cfg.SMTPFromEmail = value
		} else {
			slog.Warn("invalid SMTP sender address; using server default", "key", "notify.email.from_email")
		}
	}
	ssl := nestedMap(values, "ssl")
	if enabled, ok := parseConfigBool(ssl["enabled"]); ok {
		cfg.SSLEnabled = enabled
	}
	if value := stringValue(ssl["cert"]); value != "" {
		cfg.SSLCert = value
	}
	if value := stringValue(ssl["key"]); value != "" {
		cfg.SSLKey = value
	}
	if value := stringValue(ssl["min_version"]); value != "" {
		switch strings.ToUpper(strings.TrimSpace(value)) {
		case "TLS1.2", "TLS1.3":
			cfg.SSLMinVersion = strings.ToUpper(strings.TrimSpace(value))
		default:
			slog.Warn("invalid minimum TLS version; using default", "key", "ssl.min_version", "default", cfg.SSLMinVersion)
		}
	}
	letsencrypt := nestedMap(ssl, "letsencrypt")
	if enabled, ok := parseConfigBool(letsencrypt["enabled"]); ok {
		cfg.SSLLetsEncryptEnabled = enabled
	}
	if staging, ok := parseConfigBool(letsencrypt["staging"]); ok {
		cfg.SSLLetsEncryptStaging = staging
	}
	if value, ok := letsencrypt["email"].(string); ok && settingIsUsable("ssl.letsencrypt.email", value) {
		cfg.SSLLetsEncryptEmail = value
	}
	if value, ok := letsencrypt["challenge"].(string); ok && settingIsUsable("ssl.letsencrypt.challenge", value) {
		cfg.SSLLetsEncryptChallenge = value
	}
	if value, ok := letsencrypt["dns_provider"].(string); ok && settingIsUsable("ssl.letsencrypt.dns_provider", value) {
		cfg.SSLLetsEncryptDNSProvider = value
	}
	if domains, valid := strictStringList(letsencrypt["domains"]); valid && settingIsUsable("ssl.letsencrypt.domains", domains) {
		cfg.SSLLetsEncryptDomains = domains
	}
	metrics, _ := values["metrics"].(map[string]any)
	if raw, exists := metrics["enabled"]; exists {
		if enabled, ok := parseConfigBool(raw); ok {
			cfg.MetricsEnabled = enabled
		} else {
			slog.Warn("invalid metrics enabled setting; using default", "key", "metrics.enabled")
		}
	}
	if raw, exists := nestedMap(metrics, "root")["enabled"]; exists {
		if enabled, ok := parseConfigBool(raw); ok {
			cfg.MetricsRootEnabled = enabled
		} else {
			slog.Warn("invalid metrics root alias setting; using default", "key", "metrics.root.enabled")
		}
	}
	if raw, exists := metrics["allow_unauthenticated"]; exists {
		if enabled, ok := parseConfigBool(raw); ok {
			cfg.MetricsAllowUnauthenticated = enabled
		} else {
			slog.Warn("invalid metrics authentication setting; using default", "key", "metrics.allow_unauthenticated")
		}
	}
	if raw, exists := metrics["include_system"]; exists {
		if enabled, ok := parseConfigBool(raw); ok {
			cfg.MetricsIncludeSystem = enabled
		}
	}
	if raw, exists := metrics["include_runtime"]; exists {
		if enabled, ok := parseConfigBool(raw); ok {
			cfg.MetricsIncludeRuntime = enabled
		}
	}
	if values, ok := floatList(metrics["duration_buckets"]); ok && settingIsUsable("metrics.duration_buckets", metrics["duration_buckets"]) {
		cfg.MetricsDurationBuckets = values
	} else if metrics["duration_buckets"] != nil {
		slog.Warn("invalid metrics duration buckets; using defaults", "key", "metrics.duration_buckets")
	}
	if values, ok := floatList(metrics["size_buckets"]); ok && settingIsUsable("metrics.size_buckets", metrics["size_buckets"]) {
		cfg.MetricsSizeBuckets = values
	} else if metrics["size_buckets"] != nil {
		slog.Warn("invalid metrics size buckets; using defaults", "key", "metrics.size_buckets")
	}
	cfg.MetricsPrometheusToken = stringValue(nestedMap(metrics, "prometheus")["token"])
	cfg.MetricsGrafanaToken = stringValue(nestedMap(metrics, "grafana")["token"])
	loki := nestedMap(metrics, "loki")
	lokiToken := nestedMap(loki, "token")
	cfg.MetricsLokiToken = stringValue(lokiToken["pull"])
	cfg.MetricsLokiPushToken = stringValue(lokiToken["push"])
	if raw, exists := loki["enabled"]; exists {
		if enabled, ok := parseConfigBool(raw); ok {
			cfg.MetricsLokiEnabled = enabled
		} else {
			slog.Warn("invalid Loki enabled setting; using default", "key", "metrics.loki.enabled")
		}
	}
	if raw, exists := loki["debug"]; exists {
		if enabled, ok := parseConfigBool(raw); ok {
			cfg.MetricsLokiDebug = enabled
		} else {
			slog.Warn("invalid Loki debug setting; using default", "key", "metrics.loki.debug")
		}
	}
	cfg.MetricsLokiURL = stringValue(loki["url"])
	cfg.MetricsLokiTenant = stringValue(loki["tenant"])
	cfg.MetricsLokiUsername = stringValue(loki["username"])
	cfg.MetricsLokiPassword = stringValue(loki["password"])
	cfg.MetricsLokiEnvironment = stringValue(loki["environment"])
	if cfg.MetricsLokiEnabled && cfg.MetricsLokiURL == "" {
		slog.Warn("Loki delivery disabled because its push URL is empty", "key", "metrics.loki.url")
		cfg.MetricsLokiEnabled = false
	}
	syslog := nestedMap(nestedMap(values, "log"), "syslog")
	if raw, exists := syslog["enabled"]; exists {
		if enabled, ok := parseConfigBool(raw); ok {
			cfg.SyslogEnabled = enabled
		} else {
			slog.Warn("invalid remote syslog enabled setting; using default", "key", "log.syslog.enabled")
		}
	}
	if raw, exists := syslog["forward_debug"]; exists {
		if enabled, ok := parseConfigBool(raw); ok {
			cfg.SyslogForwardDebug = enabled
		} else {
			slog.Warn("invalid remote syslog debug setting; using default", "key", "log.syslog.forward_debug")
		}
	}
	cfg.SyslogAddress = stringValue(syslog["address"])
	if transport := strings.ToLower(strings.TrimSpace(stringValue(syslog["transport"]))); transport != "" {
		if transport == "udp" || transport == "tcp" || transport == "tls" {
			cfg.SyslogTransport = transport
		} else {
			slog.Warn("invalid remote syslog transport; using default", "key", "log.syslog.transport", "default", cfg.SyslogTransport)
		}
	}
	if value := stringValue(syslog["app_name"]); value != "" {
		cfg.SyslogAppName = value
	}
	if value := strings.ToLower(strings.TrimSpace(stringValue(syslog["facility"]))); value != "" {
		cfg.SyslogFacility = value
	}
	if raw, exists := syslog["tls_verify_peer"]; exists {
		if verify, ok := parseConfigBool(raw); ok {
			cfg.SyslogTLSVerifyPeer = verify
		} else {
			slog.Warn("invalid remote syslog TLS verification setting; using default", "key", "log.syslog.tls_verify_peer")
		}
	}
	cfg.SyslogTLSCAFile = stringValue(syslog["tls_ca_file"])
	cfg.SyslogTLSClientCertFile = stringValue(syslog["tls_client_cert_file"])
	cfg.SyslogTLSClientKeyFile = stringValue(syslog["tls_client_key_file"])
	if cfg.SyslogEnabled && cfg.SyslogAddress == "" {
		slog.Warn("remote syslog disabled because its address is empty", "key", "log.syslog.address")
		cfg.SyslogEnabled = false
	}
	if cfg.MetricsEnabled && (cfg.MetricsPrometheusToken == "" || cfg.MetricsGrafanaToken == "" || cfg.MetricsLokiToken == "") {
		slog.Error("metrics service authentication is unavailable", "key", "metrics.*.token")
	}
	healthz, _ := values["healthz"].(map[string]any)
	rootHealthz, _ := healthz["root"].(map[string]any)
	if raw, exists := rootHealthz["enabled"]; exists {
		if enabled, ok := parseConfigBool(raw); ok {
			cfg.RootHealthzEnabled = enabled
		} else {
			slog.Warn("invalid root health alias setting; using default", "key", "healthz.root.enabled")
		}
	}
	page, _ := values["page"].(map[string]any)
	help, _ := page["help"].(map[string]any)
	if value, ok := help["content"].(string); ok && len(value) <= 65536 {
		cfg.HelpContent = value
	} else if help["content"] != nil {
		slog.Warn("invalid help content ignored", "key", "page.help.content")
	}
	if value, ok := help["mcp"].(string); ok && len(value) <= 65536 {
		cfg.MCPProjectHelp = value
	} else if help["mcp"] != nil {
		slog.Warn("invalid MCP help content ignored", "key", "page.help.mcp")
	}
	web, _ := values["web"].(map[string]any)
	if raw, exists := web["cors"]; exists {
		if value, ok := raw.(string); ok && validCORSPolicy(value) {
			cfg.CORSPolicy = strings.TrimSpace(value)
		} else {
			slog.Warn("invalid CORS policy ignored", "key", "web.cors")
		}
	}
	robots, _ := web["robots"].(map[string]any)
	if raw, exists := robots["allow"]; exists {
		if validPathList(raw) {
			cfg.RobotsAllow = stringList(raw)
		} else {
			slog.Warn("invalid robots path list ignored", "key", "web.robots.allow")
		}
	}
	if raw, exists := robots["deny"]; exists {
		if validPathList(raw) {
			cfg.RobotsDeny = stringList(raw)
		} else {
			slog.Warn("invalid robots path list ignored", "key", "web.robots.deny")
		}
	}
	server, _ := values["server"].(map[string]any)
	data, _ := values["data"].(map[string]any)
	if value := stringValue(data["dir"]); value != "" && !flagWasSetName(args, "data") && os.Getenv("DATA_DIR") == "" {
		cfg.DataDir = value
	}
	cache, _ := values["cache"].(map[string]any)
	if value := stringValue(cache["dir"]); value != "" && !flagWasSetName(args, "cache") && os.Getenv("CACHE_DIR") == "" {
		cfg.CacheDir = value
	}
	logConfig, _ := values["log"].(map[string]any)
	if value := stringValue(logConfig["dir"]); value != "" && !flagWasSetName(args, "log") && os.Getenv("LOG_DIR") == "" {
		cfg.LogDir = value
	}
	accessLog, _ := logConfig["access"].(map[string]any)
	if value := stringValue(accessLog["type"]); value != "" && validAccessLogType(value) {
		cfg.AccessLogType = strings.ToLower(strings.TrimSpace(value))
	}
	if value := stringValue(accessLog["file"]); value != "" && validLogFileName(value) {
		cfg.AccessLogFile = value
	}
	if value, ok := logConfig["custom"].(string); ok {
		cfg.AccessLogFormat = value
	}
	dnsConfig, _ := values["dns"].(map[string]any)
	if raw, exists := dnsConfig["enabled"]; exists {
		if value, valid := parseConfigBool(raw); valid {
			cfg.DNSEnabled = value
		}
	}
	if value := stringValue(dnsConfig["address"]); value != "" && validListenAddress(value) {
		cfg.DNSAddress = value
	}
	if value := scalarString(dnsConfig["port"]); value != "" && validPort(value) {
		cfg.DNSPort = value
	}
	if raw, exists := dnsConfig["allowed_sources"]; exists {
		cfg.DNSAllowedSources, _ = strictStringList(raw)
	}
	socksConfig, _ := values["socks"].(map[string]any)
	if raw, exists := socksConfig["enabled"]; exists {
		if value, valid := parseConfigBool(raw); valid {
			cfg.SOCKSEnabled = value
		}
	}
	if value := stringValue(socksConfig["address"]); value != "" && validListenAddress(value) {
		cfg.SOCKSAddress = value
	}
	if value := scalarString(socksConfig["port"]); value != "" && validPort(value) {
		cfg.SOCKSPort = value
	}
	if raw, exists := socksConfig["allowed_sources"]; exists {
		cfg.SOCKSAllowedSources, _ = strictStringList(raw)
	}
	httpProxyConfig, _ := values["http_proxy"].(map[string]any)
	if raw, exists := httpProxyConfig["enabled"]; exists {
		if value, valid := parseConfigBool(raw); valid {
			cfg.HTTPProxyEnabled = value
		}
	}
	if value := stringValue(httpProxyConfig["address"]); value != "" && validListenAddress(value) {
		cfg.HTTPProxyAddress = value
	}
	if value := scalarString(httpProxyConfig["port"]); value != "" && validPort(value) {
		cfg.HTTPProxyPort = value
	}
	if raw, exists := httpProxyConfig["allowed_sources"]; exists {
		cfg.HTTPProxyAllowedSources, _ = strictStringList(raw)
	}
	backup, _ := values["backup"].(map[string]any)
	if value := stringValue(backup["dir"]); value != "" && !flagWasSetName(args, "backup") && os.Getenv("BACKUP_DIR") == "" {
		cfg.BackupDir = value
	}
	tokenSettings, _ := security["tokens"].(map[string]any)
	if raw, exists := tokenSettings["default_expiry"]; exists {
		if duration, err := parseTokenDuration(raw); err == nil {
			cfg.TokenDefaultExpiry = duration
		} else {
			slog.Warn("invalid administrator token default expiry; using default", "key", "security.tokens.default_expiry", "default", "0")
		}
	}
	if raw, exists := tokenSettings["max_expiry"]; exists {
		if duration, err := parseTokenDuration(raw); err == nil && duration > 0 {
			cfg.TokenMaxExpiry = duration
		} else {
			slog.Warn("invalid administrator token maximum expiry; using default", "key", "security.tokens.max_expiry", "default", "365d")
		}
	}
	torConfig, _ := values["tor"].(map[string]any)
	for key, target := range map[string]*bool{"enabled": &cfg.TorEnabled, "expose": &cfg.TorExpose, "use_network": &cfg.TorUseNetwork, "allow_user_preference": &cfg.TorAllowUserPreference} {
		if raw, exists := torConfig[key]; exists {
			if parsed, ok := parseConfigBool(raw); ok {
				*target = parsed
			} else {
				slog.Warn("invalid Tor boolean setting; using default", "key", "tor."+key)
			}
		}
	}
	if value := stringValue(torConfig["binary"]); value != "" {
		cfg.TorBinary = value
	}
	if value := stringValue(torConfig["contact_email"]); value != "" {
		cfg.TorContactEmail = value
	}
	i2pConfig, _ := values["i2p"].(map[string]any)
	if raw, exists := i2pConfig["enabled"]; exists {
		if parsed, ok := parseConfigBool(raw); ok {
			cfg.I2PEnabled = parsed
		} else {
			slog.Warn("invalid I2P boolean setting; using default", "key", "i2p.enabled")
		}
	}
	if raw, ok := i2pConfig["expose"].(bool); ok {
		cfg.I2PExpose = raw
	}
	cfg.I2PBinary = stringValue(i2pConfig["binary"])
	cfg.I2PSAMAddress = stringValue(i2pConfig["sam_address"])
	if geoipConfig, ok := values["geoip"].(map[string]any); ok {
		policy := cfg.GeoIPPolicy
		policy.DenyCountries = configStringList(geoipConfig["deny_countries"], policy.DenyCountries)
		policy.AllowCountries = configStringList(geoipConfig["allow_countries"], policy.AllowCountries)
		if value, ok := geoipConfig["unknown_behavior"].(string); ok {
			policy.UnknownBehavior = value
		}
		if value, ok := geoipConfig["tor_behavior"].(string); ok {
			policy.TorBehavior = value
		}
		if value, ok := geoipConfig["content_restrictions"].(map[string]any); ok {
			policy.ContentRestrictions = configStringMap(value)
		}
		if value, ok := geoipConfig["presets"].(map[string]any); ok {
			policy.Presets = configStringMap(value)
		}
		if normalized, err := geoip.NormalizePolicy(policy); err == nil {
			cfg.GeoIPPolicy = normalized
		} else {
			slog.Warn("invalid GeoIP policy; using defaults", "error", err)
		}
	}
	updateConfig, _ := values["update"].(map[string]any)
	if value, ok := updateConfig["cli_min_version"].(string); ok {
		cfg.CLIMinVersion = strings.TrimSpace(value)
	}
	schedulerConfig, _ := values["scheduler"].(map[string]any)
	if value := stringValue(schedulerConfig["timezone"]); value != "" {
		cfg.SchedulerTimezone = value
	}
	if value := stringValue(schedulerConfig["catch_up_window"]); value != "" {
		if duration, err := time.ParseDuration(value); err == nil && duration > 0 {
			cfg.SchedulerCatchUpWindow = duration
		} else {
			slog.Warn("invalid scheduler.catch_up_window; using default", "key", "scheduler.catch_up_window", "default", "1h")
		}
	}
	for name, raw := range schedulerConfig {
		settings, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if schedule := stringValue(settings["schedule"]); schedule != "" {
			cfg.SchedulerSchedules[name] = schedule
		}
		if enabled, ok := settings["enabled"].(bool); ok {
			cfg.SchedulerEnabled[name] = enabled
		}
		if retryOnFail, ok := settings["retry_on_fail"].(bool); ok {
			cfg.SchedulerRetryOnFail[name] = retryOnFail
		} else if _, exists := settings["retry_on_fail"]; exists {
			slog.Warn("invalid scheduler retry setting; using default", "key", "scheduler."+name+".retry_on_fail", "default", cfg.SchedulerRetryOnFail[name])
		}
		if retryDelay := stringValue(settings["retry_delay"]); retryDelay != "" {
			if duration, err := time.ParseDuration(retryDelay); err == nil && duration > 0 {
				cfg.SchedulerRetryDelay[name] = duration
			} else {
				defaultDelay := cfg.SchedulerRetryDelay[name]
				if defaultDelay <= 0 {
					defaultDelay = 5 * time.Minute
				}
				slog.Warn("invalid scheduler retry delay; using default", "key", "scheduler."+name+".retry_delay", "default", defaultDelay.String())
			}
		}
		if timeout := stringValue(settings["timeout"]); timeout != "" {
			if duration, err := time.ParseDuration(timeout); err == nil && duration > 0 {
				cfg.SchedulerTimeout[name] = duration
			} else {
				slog.Warn("invalid scheduler task timeout; using default", "key", "scheduler."+name+".timeout", "default", "1h")
			}
		}
	}
	if value := stringValue(server["address"]); value != "" && !flagWasSetName(args, "address") && os.Getenv("LISTEN") == "" {
		cfg.Address = value
	}
	if value := scalarString(server["port"]); value != "" && !flagWasSetName(args, "port") && os.Getenv("PORT") == "" {
		cfg.Port = value
	}
	if value := stringValue(server["mode"]); value != "" && !validModeFlag(args) && !validModeEnvironment() {
		cfg.Mode = value
	}
	if value := stringValue(server["fqdn"]); value != "" {
		cfg.FQDN = value
	}
	applyContactConfig(cfg, values)
	if value, ok := server["pid"].(bool); ok {
		cfg.PIDEnabled = value
	} else if _, exists := server["pid"]; exists {
		slog.Warn("invalid configured server.pid; using default", "key", "server.pid", "default", true)
	}
	if value, ok := server["daemonize"].(bool); ok && !flagWasSetName(args, "daemon") {
		cfg.Daemon = value
	} else if _, exists := server["daemonize"]; exists {
		if _, valid := server["daemonize"].(bool); !valid {
			slog.Warn("invalid configured server.daemonize; using default", "key", "server.daemonize", "default", false)
		}
	}
	if value := stringValue(server["admin_path"]); value != "" {
		cfg.AdminPath = value
	}
	if value, ok := server["baseurl"].(string); ok && !flagWasSetName(args, "baseurl") {
		cfg.BaseURL = value
	}
	proxy, _ := values["proxy"].(map[string]any)
	if entries, err := normalizeTrustedProxies(proxy["trusted"]); err == nil {
		cfg.TrustedProxies = entries
	}
	cfg.ProxyIPHeader = "auto"
	if value, ok := proxy["ip_header"].(string); ok {
		if validProxyIPHeader(value) {
			cfg.ProxyIPHeader = strings.ToLower(strings.TrimSpace(value))
		} else if strings.TrimSpace(value) != "" {
			slog.Warn("invalid configuration value ignored", "key", "proxy.ip_header", "default", "auto")
		}
	}
	limits, _ := values["limit"].(map[string]any)
	if number, err := strconv.Atoi(scalarString(limits["max_active_requests"])); err == nil && number >= 1 && number <= 65536 {
		cfg.MaxActiveRequests = number
	}
	if size, err := parseSize(limits["max_body_size"]); err == nil {
		cfg.MaxBodySize = size
	}
	if value, ok := limits["read_timeout"].(string); ok {
		if duration, err := time.ParseDuration(value); err == nil && duration > 0 {
			cfg.ReadTimeout = duration
		}
	}
	if value, ok := limits["write_timeout"].(string); ok {
		if duration, err := time.ParseDuration(value); err == nil && duration > 0 {
			cfg.WriteTimeout = duration
		}
	}
	if value, ok := limits["idle_timeout"].(string); ok {
		if duration, err := time.ParseDuration(value); err == nil && duration > 0 {
			cfg.IdleTimeout = duration
		}
	}
}

func applyContactConfig(cfg *ServerConfig, values map[string]any) {
	contact := nestedMap(values, "contact")
	roles := []string{"admin", "security", "abuse", "general", "dpo"}
	cfg.ContactSettings = make(map[string]any, 25)
	for _, role := range roles {
		roleSettings := nestedMap(contact, role)
		for _, key := range []string{"email", "name", "webhooks_telegram", "webhooks_discord", "webhooks_slack", "webhooks_generic"} {
			value := stringValue(roleSettings[key])
			if role == "admin" && key == "email" && value == "" {
				value = "webmaster@" + cfg.FQDN
			}
			if role == "security" && key == "email" && value == "" {
				value = "security@" + cfg.FQDN
			}
			if key == "email" && value != "" && !validSMTPMailbox(value) {
				slog.Warn("invalid contact mailbox ignored", "key", "contact."+role+"."+key)
				switch role {
				case "admin":
					value = "webmaster@" + cfg.FQDN
				case "security":
					value = "security@" + cfg.FQDN
				default:
					value = ""
				}
			}
			if strings.ContainsAny(value, "\r\n\x00") || len(value) > 4096 {
				slog.Warn("invalid contact setting ignored", "key", "contact."+role+"."+key)
				value = ""
			}
			cfg.ContactSettings["contact."+role+"."+key] = value
		}
	}
	pageContact := nestedMap(values, "page", "contact")
	if value, exists := pageContact["enabled"]; exists {
		if enabled, ok := parseConfigBool(value); ok {
			cfg.ContactEnabled = enabled
		} else {
			slog.Warn("invalid contact page enabled value; using default", "key", "page.contact.enabled")
		}
	}
	if value := stringValue(pageContact["captcha"]); value != "" {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "simple", "recaptcha", "hcaptcha":
			cfg.ContactCaptcha = strings.ToLower(strings.TrimSpace(value))
		default:
			slog.Warn("invalid contact captcha provider; using simple", "key", "page.contact.captcha")
		}
	}
	cfg.ContactCaptchaSiteKey = stringValue(pageContact["captcha_site_key"])
	cfg.ContactCaptchaSecretKey = stringValue(pageContact["captcha_secret_key"])
	if len(cfg.ContactCaptchaSiteKey) > 4096 || len(cfg.ContactCaptchaSecretKey) > 4096 {
		slog.Warn("contact captcha key exceeds the supported length; using simple captcha", "key", "page.contact.captcha")
		cfg.ContactCaptcha, cfg.ContactCaptchaSiteKey, cfg.ContactCaptchaSecretKey = "simple", "", ""
	}
	if cfg.ContactCaptcha != "simple" && (cfg.ContactCaptchaSiteKey == "" || cfg.ContactCaptchaSecretKey == "") {
		missing := "page.contact.captcha_site_key"
		if cfg.ContactCaptchaSiteKey != "" {
			missing = "page.contact.captcha_secret_key"
		}
		slog.Warn("contact captcha provider is missing a required key; using simple", "key", missing)
		cfg.ContactCaptcha, cfg.ContactCaptchaSiteKey, cfg.ContactCaptchaSecretKey = "simple", "", ""
	}
	if value, ok := pageContact["success_message"].(string); ok && len(value) <= 2000 && !strings.ContainsRune(value, '\x00') {
		cfg.ContactSuccessMessage = value
	}
}

func validSMTPMailbox(value string) bool {
	if value == "" || len(value) > 320 || strings.ContainsAny(value, "\r\n\x00") {
		return false
	}
	address, err := mail.ParseAddress(value)
	return err == nil && address.Address == value
}

func stringList(value any) []string {
	switch values := value.(type) {
	case []string:
		return append([]string(nil), values...)
	case []any:
		result := make([]string, 0, len(values))
		for _, item := range values {
			if entry, ok := item.(string); ok {
				result = append(result, entry)
			}
		}
		return result
	default:
		return nil
	}
}

func strictStringList(value any) ([]string, bool) {
	switch values := value.(type) {
	case []string:
		return append([]string(nil), values...), true
	case []any:
		result := make([]string, 0, len(values))
		for _, item := range values {
			entry, ok := item.(string)
			if !ok {
				return nil, false
			}
			result = append(result, entry)
		}
		return result, true
	default:
		return nil, false
	}
}

func setDefaultPort(path, port string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return err
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return errors.New("server.yml root must be a mapping")
	}
	root := document.Content[0]
	var server *yaml.Node
	for index := 0; index+1 < len(root.Content); index += 2 {
		if root.Content[index].Value == "server" {
			server = root.Content[index+1]
			break
		}
	}
	if server == nil {
		server = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "server"}, server)
	}
	if server.Kind != yaml.MappingNode {
		return errors.New("server config must be a mapping")
	}
	for index := 0; index+1 < len(server.Content); index += 2 {
		if server.Content[index].Value == "port" {
			server.Content[index+1] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: port}
			return writeYAMLNode(path, &document)
		}
	}
	server.Content = append(server.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "port"}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: port})
	return writeYAMLNode(path, &document)
}

func writeYAMLNode(path string, document *yaml.Node) error {
	data, err := yaml.Marshal(document)
	if err != nil {
		return err
	}
	return writePrivateFile(path, data)
}

func flagWasSetName(args []string, name string) bool {
	for _, arg := range args {
		if arg == "--"+name || strings.HasPrefix(arg, "--"+name+"=") {
			return true
		}
	}
	return false
}

func stringValue(value any) string {
	text, _ := value.(string)
	return text
}

func floatList(value any) ([]float64, bool) {
	var items []any
	switch typed := value.(type) {
	case []any:
		items = typed
	case []float64:
		items = make([]any, len(typed))
		for index, number := range typed {
			items[index] = number
		}
	default:
		return nil, false
	}
	if len(items) == 0 {
		return nil, false
	}
	result := make([]float64, 0, len(items))
	previous := 0.0
	for _, item := range items {
		var number float64
		switch typed := item.(type) {
		case int:
			number = float64(typed)
		case int64:
			number = float64(typed)
		case uint64:
			number = float64(typed)
		case float64:
			number = typed
		default:
			return nil, false
		}
		if number <= previous {
			return nil, false
		}
		result = append(result, number)
		previous = number
	}
	return result, true
}

func scalarString(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case int:
		return fmt.Sprint(typed)
	case int64:
		return fmt.Sprint(typed)
	case uint64:
		return fmt.Sprint(typed)
	default:
		return ""
	}
}
