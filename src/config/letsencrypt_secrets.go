package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

var dnsCredentialNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func ReadLetsEncryptDNSCredentials(configDir string) (map[string]string, error) {
	path, values, err := readSecrets(configDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]string{}, nil
		}
		return nil, fmt.Errorf("read secrets file: %w", err)
	}
	credentials := nestedMap(values, "ssl", "letsencrypt", "dns_credentials")
	result := make(map[string]string, len(credentials))
	changed := false
	var key []byte
	for name, raw := range credentials {
		if name == "DNSUPDATE_TSIG_FILE" {
			changed = true
			continue
		}
		if !dnsCredentialNamePattern.MatchString(name) {
			return nil, fmt.Errorf("DNS credential variable %q is invalid", name)
		}
		value, ok := raw.(string)
		if !ok || value == "" {
			continue
		}
		if strings.HasPrefix(value, encryptedSecretPrefix) {
			if key == nil {
				key, err = secretEncryptionKey(path, values, false)
				if err != nil {
					return nil, err
				}
			}
			value, err = decryptSecret(key, value)
			if err != nil {
				return nil, fmt.Errorf("decrypt DNS credential %s: %w", name, err)
			}
		} else {
			result[name] = value
			changed = true
			continue
		}
		result[name] = value
	}
	if changed {
		if err := SaveLetsEncryptDNSCredentials(configDir, result); err != nil {
			return nil, fmt.Errorf("migrate DNS credentials: %w", err)
		}
	}
	return result, nil
}

func SaveLetsEncryptDNSCredentials(configDir string, credentials map[string]string) error {
	if strings.TrimSpace(configDir) == "" {
		return errors.New("configuration directory is required")
	}
	path := filepath.Join(configDir, "secrets.yml")
	contents, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read secrets file: %w", err)
	}
	values := make(map[string]any)
	if err := yaml.Unmarshal(contents, &values); err != nil {
		return fmt.Errorf("parse secrets values: %w", err)
	}
	key, err := secretEncryptionKey(path, values, true)
	if err != nil {
		return err
	}
	encoded := make(map[string]string, len(credentials))
	for name, value := range credentials {
		if name == "DNSUPDATE_TSIG_FILE" {
			continue
		}
		if !dnsCredentialNamePattern.MatchString(name) || strings.ContainsRune(value, '\x00') {
			return fmt.Errorf("DNS credential variable %q is invalid", name)
		}
		if value == "" {
			continue
		}
		encoded[name], err = encryptSecret(key, value)
		if err != nil {
			return fmt.Errorf("encrypt DNS credential %s: %w", name, err)
		}
	}
	contents, err = os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read secrets file: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(contents, &document); err != nil {
		return fmt.Errorf("parse secrets file: %w", err)
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return errors.New("secrets file root must be a mapping")
	}
	root := document.Content[0]
	credentialsNode := secretMappingNode(root, []string{"ssl", "letsencrypt", "dns_credentials"}, true)
	if credentialsNode == nil {
		return errors.New("secrets DNS credentials path is not a mapping")
	}
	for name := range mappingKeys(credentialsNode) {
		if _, keep := encoded[name]; !keep {
			removeMappingKey(credentialsNode, name)
		}
	}
	for name, value := range encoded {
		if err := setSecretScalar(root, []string{"ssl", "letsencrypt", "dns_credentials", name}, value, "!!str"); err != nil {
			return err
		}
	}
	return writeYAMLNode(path, &document)
}

func migrateLetsEncryptDNSCredentials(configDir string, merged map[string]any) error {
	credentials, err := ReadLetsEncryptDNSCredentials(configDir)
	if err != nil {
		return err
	}
	letsencrypt := nestedMap(nestedMap(merged, "ssl"), "letsencrypt")
	raw, exists := letsencrypt["dns_credentials"]
	if !exists || raw == nil {
		return nil
	}
	provided, ok := raw.(map[string]any)
	if !ok {
		return errors.New("ssl.letsencrypt.dns_credentials must be a flat map")
	}
	for name, rawValue := range provided {
		if name == "DNSUPDATE_TSIG_FILE" {
			continue
		}
		value, valid := rawValue.(string)
		if !valid || !dnsCredentialNamePattern.MatchString(name) || strings.ContainsRune(value, '\x00') {
			return fmt.Errorf("DNS credential variable %q is invalid", name)
		}
		if value != "" {
			credentials[name] = value
		}
	}
	if err := SaveLetsEncryptDNSCredentials(configDir, credentials); err != nil {
		return err
	}
	if err := removeDNSCredentialsFromConfig(configDir); err != nil {
		return err
	}
	if credentialsNode, ok := letsencrypt["dns_credentials"].(map[string]any); ok {
		if _, configured := credentialsNode["DNSUPDATE_TSIG_FILE"]; configured {
			letsencrypt["dns_credentials"] = map[string]any{"DNSUPDATE_TSIG_FILE": credentialsNode["DNSUPDATE_TSIG_FILE"]}
		} else {
			delete(letsencrypt, "dns_credentials")
		}
	}
	return nil
}

func removeDNSCredentialsFromConfig(configDir string) error {
	paths := []string{filepath.Join(configDir, "server.yml"), filepath.Join(configDir, "server.yaml")}
	entries, err := os.ReadDir(filepath.Join(configDir, "server.d"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || (!strings.HasSuffix(entry.Name(), ".yml") && !strings.HasSuffix(entry.Name(), ".yaml")) {
			continue
		}
		paths = append(paths, filepath.Join(configDir, "server.d", entry.Name()))
	}
	for _, path := range paths {
		contents, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		var document yaml.Node
		if err := yaml.Unmarshal(contents, &document); err != nil {
			return fmt.Errorf("parse configuration source %s: %w", filepath.Base(path), err)
		}
		if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
			continue
		}
		ssl := mappingValue(document.Content[0], "ssl")
		letsencrypt := mappingValue(ssl, "letsencrypt")
		if letsencrypt == nil || letsencrypt.Kind != yaml.MappingNode || mappingValue(letsencrypt, "dns_credentials") == nil {
			continue
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("configuration source %s is a symlink and cannot be migrated safely", filepath.Base(path))
		}
		credentials := mappingValue(letsencrypt, "dns_credentials")
		for key := range mappingKeys(credentials) {
			if key != "DNSUPDATE_TSIG_FILE" {
				removeMappingKey(credentials, key)
			}
		}
		if len(credentials.Content) == 0 {
			removeMappingKey(letsencrypt, "dns_credentials")
		}
		if err := writeYAMLNode(path, &document); err != nil {
			return fmt.Errorf("remove plaintext DNS credentials from %s: %w", filepath.Base(path), err)
		}
	}
	return nil
}

func secretMappingNode(root *yaml.Node, path []string, create bool) *yaml.Node {
	current := root
	for _, key := range path {
		child := mappingValue(current, key)
		if child == nil && create {
			child = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			current.Content = append(current.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, child)
		}
		if child == nil || child.Kind != yaml.MappingNode {
			return nil
		}
		current = child
	}
	return current
}

func mappingKeys(node *yaml.Node) map[string]struct{} {
	keys := make(map[string]struct{}, len(node.Content)/2)
	for index := 0; index+1 < len(node.Content); index += 2 {
		keys[node.Content[index].Value] = struct{}{}
	}
	return keys
}

func removeMappingKey(node *yaml.Node, key string) {
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			node.Content = append(node.Content[:index], node.Content[index+2:]...)
			return
		}
	}
}
