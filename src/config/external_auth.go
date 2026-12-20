package config

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/auth"
	"gopkg.in/yaml.v3"
)

const externalAuthConfigFile = "zzzz-casanon-auth.yml"

func ReadExternalProviders(configDir string) (map[string]auth.ProviderFamily, error) {
	files, err := serverConfigFiles(configDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	values := make(map[string]any)
	for _, file := range files {
		if err := mergeConfigFile(values, file); err != nil {
			slog.Warn("external authentication configuration drop-in ignored", "file", file, "error", err)
		}
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	secretValues, err := readYAMLMap(secretsPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	secretAuth, _ := secretValues["auth"].(map[string]any)
	configAuth, _ := values["auth"].(map[string]any)
	result := make(map[string]auth.ProviderFamily, 3)
	for _, familyName := range []string{"oidc", "ldap", "saml"} {
		familyValues, _ := configAuth[familyName].(map[string]any)
		family := auth.ProviderFamily{Enabled: boolOrDefault(familyValues["enabled"], false)}
		secretFamily, _ := secretAuth[familyName].(map[string]any)
		secretProviders := providersByName(secretFamily["providers"])
		for _, raw := range providerMaps(familyValues["providers"]) {
			provider, parseErr := decodeExternalProvider(familyName, raw)
			if parseErr != nil {
				return nil, fmt.Errorf("decode %s provider: %w", familyName, parseErr)
			}
			providerSecrets := secretProviders[provider.Name]
			if parseErr := readProviderSecrets(configDir, familyName, &provider, providerSecrets); parseErr != nil {
				return nil, fmt.Errorf("decrypt %s provider credentials: %w", familyName, parseErr)
			}
			family.Providers = append(family.Providers, provider)
		}
		if family.Providers == nil {
			family.Providers = []auth.ExternalProvider{}
		}
		result[familyName] = family
	}
	return result, nil
}

func (c *ServerConfig) SaveExternalProviders(ctx context.Context, families map[string]auth.ProviderFamily) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.ConfigDir == "" {
		return errors.New("configuration directory is required")
	}
	for _, family := range []string{"oidc", "ldap", "saml"} {
		if _, ok := families[family]; !ok {
			return fmt.Errorf("missing %s provider family", family)
		}
	}
	configValues := map[string]any{"auth": map[string]any{}}
	secretValues := map[string]any{"auth": map[string]any{}}
	for _, familyName := range []string{"oidc", "ldap", "saml"} {
		family := families[familyName]
		providers := make([]map[string]any, 0, len(family.Providers))
		secretProviders := make([]map[string]any, 0, len(family.Providers))
		for _, provider := range family.Providers {
			if err := auth.ValidateProvider(familyName, provider); err != nil {
				return fmt.Errorf("invalid %s provider %q: %w", familyName, provider.Name, err)
			}
			public, secrets, err := encodeExternalProvider(c.ConfigDir, familyName, provider)
			if err != nil {
				return fmt.Errorf("encode %s provider %q: %w", familyName, provider.Name, err)
			}
			providers = append(providers, public)
			secretProviders = append(secretProviders, secrets)
		}
		nestedMap(configValues, "auth")[familyName] = map[string]any{"enabled": family.Enabled, "providers": providers}
		nestedMap(secretValues, "auth")[familyName] = map[string]any{"providers": secretProviders}
	}
	configPath := filepath.Join(c.ConfigDir, "server.d", externalAuthConfigFile)
	if err := os.MkdirAll(filepath.Dir(configPath), 0700); err != nil {
		return fmt.Errorf("create external auth config directory: %w", err)
	}
	if err := writeConfigMap(configPath, configValues); err != nil {
		return fmt.Errorf("write external auth config: %w", err)
	}
	secretPath := filepath.Join(c.ConfigDir, "secrets.yml")
	if err := writeNestedYAML(secretPath, []string{"auth"}, secretValues["auth"]); err != nil {
		return fmt.Errorf("write external auth secrets: %w", err)
	}
	c.ExternalAuthProviders = cloneProviderFamilies(families)
	return nil
}

func (c *ServerConfig) LoadExternalProviders(ctx context.Context) (map[string]auth.ProviderFamily, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return ReadExternalProviders(c.ConfigDir)
}

func encodeExternalProvider(configDir, family string, provider auth.ExternalProvider) (map[string]any, map[string]any, error) {
	public := map[string]any{
		"name": provider.Name, "display_name": provider.DisplayName, "enabled": provider.Enabled,
		"auto_register": provider.AutoRegister, "admin_groups": provider.AdminGroups,
		"role_mapping": provider.RoleMapping, "username_resolution": provider.UsernamePolicy,
	}
	secrets := map[string]any{"name": provider.Name}
	switch family {
	case "oidc":
		public["issuer"] = provider.OIDC.Issuer
		public["client_id"] = provider.OIDC.ClientID
		public["scopes"] = provider.OIDC.Scopes
		public["claims_mapping"] = provider.ClaimsMapping
		public["pkce"] = true
		public["use_state"] = true
		public["use_nonce"] = true
		public["clock_skew"] = provider.OIDC.ClockSkew.String()
		public["discovery_cache_ttl"] = provider.OIDC.DiscoveryCacheTTL.String()
		public["token_refresh_interval"] = provider.OIDC.TokenRefreshInterval.String()
		public["rp_initiated_logout"] = provider.OIDC.RPInitiatedLogout
		public["backchannel_logout"] = provider.OIDC.BackchannelLogout
		public["revoke_sessions_on_delete"] = provider.OIDC.RevokeSessionsOnDelete
		if provider.OIDC.ClientSecret != "" {
			value, err := encryptStoredAuthSecret(configDir, provider.OIDC.ClientSecret)
			if err != nil {
				return nil, nil, err
			}
			secrets["client_secret"] = value
		}
	case "ldap":
		public["server"] = provider.LDAP.Server
		public["bind_dn"] = provider.LDAP.BindDN
		public["base_dn"] = provider.LDAP.BaseDN
		public["user_filter"] = provider.LDAP.UserFilter
		public["attributes"] = provider.LDAP.Attributes
		public["tls_mode"] = provider.LDAP.TLSMode
		public["tls_verify"] = provider.LDAP.TLSVerify
		public["connect_timeout"] = provider.LDAP.ConnectTimeout.String()
		public["request_timeout"] = provider.LDAP.RequestTimeout.String()
		public["failover_servers"] = provider.LDAP.FailoverServers
		public["follow_referrals"] = provider.LDAP.FollowReferrals
		public["page_size"] = provider.LDAP.PageSize
		public["nested_groups"] = provider.LDAP.NestedGroups
		public["bind_failure_backoff"] = provider.LDAP.BindFailureBackoff.String()
		if provider.LDAP.BindPassword != "" {
			value, err := encryptStoredAuthSecret(configDir, provider.LDAP.BindPassword)
			if err != nil {
				return nil, nil, err
			}
			secrets["bind_password"] = value
		}
	case "saml":
		public["idp_metadata_url"] = provider.SAML.IDPMetadataURL
		public["idp_metadata_xml"] = provider.SAML.IDPMetadataXML
		public["sp_entity_id"] = provider.SAML.SPEntityID
		public["acs_url"] = provider.SAML.ACSURL
		public["sign_requests"] = provider.SAML.SignRequests
		public["clock_skew"] = provider.SAML.ClockSkew.String()
		public["attribute_mapping"] = provider.SAML.AttributeMapping
		public["nameid_format"] = provider.SAML.NameIDFormat
		public["auto_generate_cert"] = provider.SAML.AutoGenerateCert
		public["cert_expiry_days"] = provider.SAML.CertExpiryDays
		public["sp_cert_path"] = provider.SAML.SPCertPath
		public["sp_key_path"] = provider.SAML.SPKeyPath
		public["sp_certificate_pem"] = provider.SAML.SPCertificatePEM
		public["slo_enabled"] = provider.SAML.SLOEnabled
		public["idp_slo_url"] = provider.SAML.IDPSLOURL
		public["allow_idp_initiated"] = provider.SAML.AllowIDPInitiated
		if provider.SAML.SPPrivateKeyPEM != "" {
			value, err := encryptStoredAuthSecret(configDir, provider.SAML.SPPrivateKeyPEM)
			if err != nil {
				return nil, nil, err
			}
			secrets["sp_private_key_pem"] = value
		}
	}
	return public, secrets, nil
}

func decodeExternalProvider(family string, values map[string]any) (auth.ExternalProvider, error) {
	provider := auth.ExternalProvider{
		Name: stringValue(values["name"]), DisplayName: stringValue(values["display_name"]),
		Enabled: boolOrDefault(values["enabled"], true), AutoRegister: boolOrDefault(values["auto_register"], false),
		AdminGroups: stringList(values["admin_groups"]), RoleMapping: configStringMapValue(values["role_mapping"]),
		ClaimsMapping: stringMap(values["claims_mapping"]),
	}
	username, _ := values["username_resolution"].(map[string]any)
	provider.UsernamePolicy = auth.UsernamePolicy{Mode: stringDefault(username["mode"], "prompt_on_first_login"), AllowCustom: boolOrDefault(username["allow_custom_on_first_login"], true)}
	switch family {
	case "oidc":
		provider.OIDC = auth.OIDCSettings{
			Issuer: stringValue(values["issuer"]), ClientID: stringValue(values["client_id"]),
			Scopes: stringList(values["scopes"]), GroupsClaim: stringDefault(values["groups_claim"], "groups"),
			PKCE: boolOrDefault(values["pkce"], true), ClockSkew: durationDefault(values["clock_skew"], 2*time.Minute),
			DiscoveryCacheTTL:      durationDefault(values["discovery_cache_ttl"], time.Hour),
			TokenRefreshInterval:   durationDefault(values["token_refresh_interval"], 15*time.Minute),
			RPInitiatedLogout:      boolOrDefault(values["rp_initiated_logout"], true),
			BackchannelLogout:      boolOrDefault(values["backchannel_logout"], false),
			RevokeSessionsOnDelete: boolOrDefault(values["revoke_sessions_on_delete"], true),
		}
	case "ldap":
		provider.LDAP = auth.LDAPSettings{
			Server: stringValue(values["server"]), BindDN: stringValue(values["bind_dn"]),
			BaseDN: stringValue(values["base_dn"]), UserFilter: stringValue(values["user_filter"]),
			Attributes: stringMap(values["attributes"]), TLSMode: stringDefault(values["tls_mode"], "starttls"),
			TLSVerify:       boolOrDefault(values["tls_verify"], true),
			ConnectTimeout:  durationDefault(values["connect_timeout"], 5*time.Second),
			RequestTimeout:  durationDefault(values["request_timeout"], 10*time.Second),
			FailoverServers: stringList(values["failover_servers"]), FollowReferrals: boolOrDefault(values["follow_referrals"], false),
			PageSize: uint32(intDefault(values["page_size"], 500)), NestedGroups: boolOrDefault(values["nested_groups"], false),
			BindFailureBackoff: durationDefault(values["bind_failure_backoff"], 30*time.Second),
		}
	case "saml":
		provider.SAML = auth.SAMLSettings{
			IDPMetadataURL: stringValue(values["idp_metadata_url"]), IDPMetadataXML: stringValue(values["idp_metadata_xml"]),
			SPEntityID: stringValue(values["sp_entity_id"]), ACSURL: stringValue(values["acs_url"]),
			SignRequests: boolOrDefault(values["sign_requests"], true), ClockSkew: durationDefault(values["clock_skew"], 2*time.Minute),
			AttributeMapping: stringMap(values["attribute_mapping"]), NameIDFormat: stringDefault(values["nameid_format"], "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"),
			AutoGenerateCert: boolOrDefault(values["auto_generate_cert"], true), SPCertPath: stringValue(values["sp_cert_path"]),
			CertExpiryDays: intDefault(values["cert_expiry_days"], 3650),
			SPKeyPath:      stringValue(values["sp_key_path"]), SPCertificatePEM: stringValue(values["sp_certificate_pem"]),
			SLOEnabled: boolOrDefault(values["slo_enabled"], true), IDPSLOURL: stringValue(values["idp_slo_url"]),
			AllowIDPInitiated: boolOrDefault(values["allow_idp_initiated"], false),
		}
	default:
		return auth.ExternalProvider{}, errors.New("unknown provider family")
	}
	return provider, nil
}

func readProviderSecrets(configDir, family string, provider *auth.ExternalProvider, secrets map[string]any) error {
	if secrets == nil {
		return nil
	}
	decrypt := func(key string) (string, error) {
		stored := stringValue(secrets[key])
		if stored == "" {
			return "", nil
		}
		if !strings.HasPrefix(stored, encryptedSecretPrefix) {
			return "", fmt.Errorf("provider secret %s is not encrypted", key)
		}
		path, values, err := readSecrets(configDir)
		if err != nil {
			return "", err
		}
		keyBytes, err := secretEncryptionKey(path, values, false)
		if err != nil {
			return "", err
		}
		return decryptSecret(keyBytes, stored)
	}
	switch family {
	case "oidc":
		value, err := decrypt("client_secret")
		provider.OIDC.ClientSecret = value
		return err
	case "ldap":
		value, err := decrypt("bind_password")
		provider.LDAP.BindPassword = value
		return err
	case "saml":
		value, err := decrypt("sp_private_key_pem")
		provider.SAML.SPPrivateKeyPEM = value
		return err
	}
	return nil
}

func encryptStoredAuthSecret(configDir, value string) (string, error) {
	path, values, err := readSecrets(configDir)
	if err != nil {
		return "", err
	}
	key, err := secretEncryptionKey(path, values, true)
	if err != nil {
		return "", err
	}
	return encryptSecret(key, value)
}

func providersByName(raw any) map[string]map[string]any {
	result := make(map[string]map[string]any)
	for _, provider := range providerMaps(raw) {
		name := stringValue(provider["name"])
		if name != "" {
			result[name] = provider
		}
	}
	return result
}

func providerMaps(raw any) []map[string]any {
	list, _ := raw.([]any)
	result := make([]map[string]any, 0, len(list))
	for _, item := range list {
		if provider, ok := item.(map[string]any); ok {
			result = append(result, provider)
		}
	}
	return result
}

func readYAMLMap(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	result := make(map[string]any)
	if err := yaml.Unmarshal(data, &result); err != nil {
		return nil, err
	}
	return result, nil
}

func writeConfigMap(path string, value map[string]any) error {
	data, err := yaml.Marshal(value)
	if err != nil {
		return err
	}
	return writePrivateFile(path, data)
}

func writeNestedYAML(path string, keys []string, value any) error {
	root, err := readYAMLMap(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if root == nil {
		root = make(map[string]any)
	}
	current := root
	for _, key := range keys[:len(keys)-1] {
		next, _ := current[key].(map[string]any)
		if next == nil {
			next = make(map[string]any)
			current[key] = next
		}
		current = next
	}
	current[keys[len(keys)-1]] = value
	data, err := yaml.Marshal(root)
	if err != nil {
		return err
	}
	return writePrivateFile(path, data)
}

func configStringMapValue(value any) map[string][]string {
	input, _ := value.(map[string]any)
	return configStringMap(input)
}

func stringMap(value any) map[string]string {
	input, _ := value.(map[string]any)
	result := make(map[string]string, len(input))
	for key, raw := range input {
		if text, ok := raw.(string); ok {
			result[key] = text
		}
	}
	return result
}

func durationDefault(value any, fallback time.Duration) time.Duration {
	if value == nil {
		return fallback
	}
	duration, err := time.ParseDuration(scalarString(value))
	if err != nil || duration < 0 {
		return fallback
	}
	return duration
}

func boolOrDefault(value any, fallback bool) bool {
	if value == nil {
		return fallback
	}
	parsed, ok := parseConfigBool(value)
	if !ok {
		return fallback
	}
	return parsed
}

func stringDefault(value any, fallback string) string {
	text := strings.TrimSpace(stringValue(value))
	if text == "" {
		return fallback
	}
	return text
}

func intDefault(value any, fallback int) int {
	if value == nil {
		return fallback
	}
	parsed, err := strconv.Atoi(scalarString(value))
	if err != nil || parsed < 0 {
		return fallback
	}
	return parsed
}

func cloneProviderFamilies(families map[string]auth.ProviderFamily) map[string]auth.ProviderFamily {
	result := make(map[string]auth.ProviderFamily, len(families))
	for name, family := range families {
		family.Providers = append([]auth.ExternalProvider(nil), family.Providers...)
		result[name] = family
	}
	return result
}
