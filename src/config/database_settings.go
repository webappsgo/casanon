package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

var databaseConnectionSettingNames = []string{
	"db.driver", "db.url", "db.host", "db.port", "db.name", "db.username", "db.sslmode",
	"db.ssl_ca", "db.ssl_cert", "db.ssl_key",
}

var databaseSettingNames = append(append([]string{}, databaseConnectionSettingNames...),
	"db.cache.path", "db.cache.sync_interval", "db.cache.max_age", "db.replicas",
	"db.sync.enabled", "db.sync.interval",
	"db.pool.max_open", "db.pool.max_idle", "db.pool.max_lifetime", "db.pool.max_idle_time",
)

var databaseURLDriverWarning sync.Once
var databaseMissingDriverWarning sync.Once

// SeedDatabaseSettings imports the database environment on first run. Once a
// connection has been saved, the file-backed settings remain authoritative.
func SeedDatabaseSettings(configDir string) error {
	if configDir == "" {
		return errors.New("configuration directory is required")
	}
	saved := map[string]any{}
	files, err := serverConfigFiles(configDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, path := range files {
		layer, readErr := readSettingLayer(path)
		if readErr != nil {
			continue
		}
		for _, key := range databaseConnectionSettingNames {
			if value := settingValue(layer, key); value != nil {
				saved[key] = value
			}
		}
	}
	secrets, readErr := readDatabaseSecretMap(filepath.Join(configDir, "secrets.yml"))
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return readErr
	}
	for key, path := range databaseSecretNames {
		if value := settingValue(secrets, strings.Join(path, ".")); value != nil {
			saved[key] = value
		}
	}
	envNames := []string{"DATABASE_URL", "DB_TYPE", "DATABASE_DRIVER", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN"}
	env := make(map[string]string, len(envNames))
	for _, name := range envNames {
		env[name] = os.Getenv(name)
	}
	if savedConnectionExists(saved) {
		var ignored []string
		for _, name := range envNames {
			if value := env[name]; value != "" && envDiffersFromSaved(name, value, saved) {
				ignored = append(ignored, name)
			}
		}
		if len(ignored) > 0 {
			slog.Warn("database environment differs from saved settings and is ignored", "variables", strings.Join(ignored, ", "))
		}
		return nil
	}
	values := make(map[string]any)
	if env["DATABASE_URL"] != "" {
		values["db.url"] = env["DATABASE_URL"]
		if driver := driverFromURL(env["DATABASE_URL"]); driver != "" {
			values["db.driver"] = driver
		}
		var ignored []string
		for _, name := range envNames[1:] {
			if env[name] != "" {
				ignored = append(ignored, name)
			}
		}
		if len(ignored) > 0 {
			slog.Warn("DATABASE_URL overrides separate database environment settings", "variables", strings.Join(ignored, ", "))
		}
	} else {
		driver := env["DB_TYPE"]
		if driver == "" {
			driver = env["DATABASE_DRIVER"]
		}
		if env["DB_TYPE"] != "" && env["DATABASE_DRIVER"] != "" && !strings.EqualFold(env["DB_TYPE"], env["DATABASE_DRIVER"]) {
			slog.Warn("DB_TYPE overrides deprecated DATABASE_DRIVER")
		}
		if normalized := normalizeDatabaseDriver(driver); normalized != "" {
			values["db.driver"] = normalized
		}
		for name, key := range map[string]string{"DB_HOST": "db.host", "DB_PORT": "db.port", "DB_NAME": "db.name", "DB_USER": "db.username", "DB_PASSWORD": "db.password", "DB_TOKEN": "db.token"} {
			if value := env[name]; value != "" {
				if key == "db.port" {
					var port int64
					if _, scanErr := fmt.Sscan(value, &port); scanErr != nil || port < 1 || port > 65535 {
						return fmt.Errorf("%s must be a valid port", name)
					}
					values[key] = port
				} else if key == "db.host" && (filepath.IsAbs(value) || strings.HasPrefix(strings.ToLower(value), "file:")) {
					values["db.url"] = value
					values["db.driver"] = "sqlite"
				} else {
					values[key] = value
				}
			}
		}
	}
	if len(values) == 0 {
		return nil
	}
	return WriteDatabaseSettings(configDir, values)
}

func NormalizeLibSQLURLToken(configDir string) error {
	settings, err := ReadDatabaseSettings(configDir)
	if err != nil {
		return err
	}
	rawURL := stringValue(settings["db.url"])
	if driverFromURL(rawURL) != "libsql" {
		return nil
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return errors.New("libSQL connection URL is invalid")
	}
	query := parsed.Query()
	urlToken := ""
	removed := false
	queryKeys := make([]string, 0, len(query))
	for key := range query {
		queryKeys = append(queryKeys, key)
	}
	sort.Strings(queryKeys)
	for _, alias := range []string{"authToken", "auth_token", "jwt"} {
		for _, key := range queryKeys {
			values := query[key]
			if !strings.EqualFold(key, alias) {
				continue
			}
			if urlToken == "" && len(values) > 0 {
				urlToken = values[0]
			}
			query.Del(key)
			removed = true
		}
	}
	for _, key := range queryKeys {
		if _, exists := query[key]; !exists {
			continue
		}
		slog.Warn("unsupported libSQL URL query parameter was discarded", "key", key)
		query.Del(key)
		removed = true
	}
	if !removed {
		return nil
	}
	parsed.RawQuery = query.Encode()
	token := stringValue(settings["db.token"])
	if token == "" {
		token = urlToken
	} else if urlToken != "" && token != urlToken {
		slog.Warn("libSQL URL token differs from the configured token; URL token was discarded", "key", "db.token")
	}
	values := map[string]any{"db.url": parsed.String(), "db.token": token}
	return WriteDatabaseSettings(configDir, values)
}

func savedConnectionExists(settings map[string]any) bool {
	for key, value := range settings {
		if strings.HasPrefix(key, "db.") && value != nil && fmt.Sprint(value) != "" && fmt.Sprint(value) != "0" {
			return true
		}
	}
	return false
}

func envDiffersFromSaved(name, value string, saved map[string]any) bool {
	if name == "DB_TYPE" || name == "DATABASE_DRIVER" {
		if driver, ok := saved["db.driver"]; ok && normalizeDatabaseDriver(value) != "" && normalizeDatabaseDriver(fmt.Sprint(driver)) == normalizeDatabaseDriver(value) {
			return false
		}
	}
	keys := map[string][]string{"DATABASE_URL": {"db.url"}, "DB_TYPE": {"db.driver"}, "DATABASE_DRIVER": {"db.driver"}, "DB_HOST": {"db.host", "db.url"}, "DB_PORT": {"db.port"}, "DB_NAME": {"db.name"}, "DB_USER": {"db.username"}, "DB_PASSWORD": {"db.password"}, "DB_TOKEN": {"db.token"}}
	for _, key := range keys[name] {
		if existing, ok := saved[key]; ok && fmt.Sprint(existing) == value {
			return false
		}
	}
	return true
}

func normalizeDatabaseDriver(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "sqlite", "sqlite2", "sqlite3":
		return "sqlite"
	case "postgres", "pgsql", "postgresql":
		return "postgres"
	case "mysql", "mariadb":
		return "mysql"
	case "mssql", "sqlserver":
		return "mssql"
	case "libsql", "turso":
		return "libsql"
	default:
		return ""
	}
}

func driverFromURL(value string) string {
	trimmed := strings.TrimSpace(value)
	lowerValue := strings.ToLower(trimmed)
	for _, key := range []string{"host=", "hostaddr=", "dbname=", "user="} {
		if strings.HasPrefix(lowerValue, key) || strings.Contains(lowerValue, " "+key) || strings.Contains(lowerValue, "\t"+key) {
			return "postgres"
		}
	}
	if filepath.IsAbs(trimmed) {
		return "sqlite"
	}
	if strings.HasPrefix(lowerValue, "server=") {
		return "mssql"
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return ""
	}
	switch strings.ToLower(parsed.Scheme) {
	case "postgres", "postgresql":
		return "postgres"
	case "mysql", "mariadb":
		return "mysql"
	case "sqlserver", "mssql":
		return "mssql"
	case "libsql", "https", "http":
		return "libsql"
	case "file":
		return "sqlite"
	default:
		return ""
	}
}

var databaseSecretNames = map[string][]string{
	"db.password": {"db", "password"},
	"db.token":    {"db", "token"},
	"db.url":      {"db", "url"},
}

// ReadDatabaseSettings returns effective database settings with secrets merged
// last, matching the server configuration precedence.
func ReadDatabaseSettings(configDir string) (map[string]any, error) {
	if configDir == "" {
		return nil, errors.New("configuration directory is required")
	}
	settings := map[string]any{
		"db.driver": "sqlite", "db.url": "", "db.host": "", "db.port": int64(0),
		"db.name": "", "db.username": "", "db.password": "", "db.token": "", "db.sslmode": "",
		"db.ssl_ca": "", "db.ssl_cert": "", "db.ssl_key": "",
		"db.cache.path": "", "db.cache.sync_interval": "30s", "db.cache.max_age": "1h",
		"db.replicas": []any{}, "db.sync.enabled": true, "db.sync.interval": "5s",
		"db.pool.max_open": int64(25), "db.pool.max_idle": int64(5),
		"db.pool.max_lifetime": "5m", "db.pool.max_idle_time": "1m",
	}
	driverConfigured := false
	files, err := serverConfigFiles(configDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for index, path := range files {
		layer, readErr := readSettingLayer(path)
		if readErr != nil {
			if index == 0 {
				return nil, readErr
			}
			continue
		}
		for _, key := range databaseSettingNames {
			if value := settingValue(layer, key); value != nil {
				settings[key] = value
				if key == "db.driver" {
					driverConfigured = true
				}
			}
		}
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	secretBytes, readErr := os.ReadFile(secretsPath)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return nil, readErr
	}
	if readErr == nil {
		var secretValues map[string]any
		if err := yaml.Unmarshal(secretBytes, &secretValues); err != nil {
			return nil, err
		}
		for key, path := range databaseSecretNames {
			if value := settingValue(secretValues, strings.Join(path, ".")); value != nil {
				settings[key] = value
			}
		}
	}
	if driver := driverFromURL(stringValue(settings["db.url"])); driver != "" {
		if configured := normalizeDatabaseDriver(stringValue(settings["db.driver"])); configured != "" && configured != driver {
			databaseURLDriverWarning.Do(func() {
				slog.Warn("database connection string selects a different driver; the connection string wins", "key", "db.url")
			})
		}
		settings["db.driver"] = driver
	} else if !driverConfigured && stringValue(settings["db.host"]) != "" {
		host := stringValue(settings["db.host"])
		if filepath.IsAbs(host) || strings.HasPrefix(strings.ToLower(host), "file:") {
			settings["db.driver"] = "sqlite"
		} else {
			settings["db.driver"] = ""
			databaseMissingDriverWarning.Do(func() {
				slog.Error("DB_TYPE is required when DB_HOST names a remote database or socket", "key", "DB_TYPE")
			})
		}
	}
	settings["db.replicas"] = inheritReplicaSync(settings["db.replicas"], settings["db.sync.enabled"])
	settings["db.password_configured"] = stringValue(settings["db.password"]) != ""
	settings["db.token_configured"] = stringValue(settings["db.token"]) != ""
	settings["db.url_secret"] = databaseURLHasCredential(stringValue(settings["db.url"]))
	return settings, nil
}

func inheritReplicaSync(value, defaultValue any) any {
	defaultSync, valid := parseConfigBool(defaultValue)
	if !valid {
		defaultSync = true
	}
	replicas, ok := value.([]any)
	if !ok {
		return value
	}
	resolved := make([]any, len(replicas))
	for index, raw := range replicas {
		replica, ok := raw.(map[string]any)
		if !ok {
			resolved[index] = raw
			continue
		}
		copy := make(map[string]any, len(replica)+1)
		for key, item := range replica {
			copy[key] = item
		}
		if syncValue, exists := copy["sync"]; exists {
			if parsed, valid := parseConfigBool(syncValue); valid {
				copy["sync"] = parsed
			} else {
				copy["sync"] = defaultSync
			}
		} else {
			copy["sync"] = defaultSync
		}
		resolved[index] = copy
	}
	return resolved
}

// WriteDatabaseSettings replaces the effective db.* settings. Secrets are
// written only to secrets.yml; a credential-bearing URL is treated as a secret.
// Nil password or token values clear those credentials, while omitted keys are
// left unchanged by the caller before this function is invoked.
func WriteDatabaseSettings(configDir string, values map[string]any) error {
	if configDir == "" {
		return errors.New("configuration directory is required")
	}
	for key := range values {
		allowed := key == "db.driver" || key == "db.url" || key == "db.host" || key == "db.port" || key == "db.name" || key == "db.username" || key == "db.sslmode" || key == "db.ssl_ca" || key == "db.ssl_cert" || key == "db.ssl_key" || key == "db.password" || key == "db.token"
		if !allowed {
			return fmt.Errorf("unsupported database setting %q", key)
		}
	}
	files, err := serverConfigFiles(configDir)
	if err != nil {
		return err
	}
	base := files[0]
	sources := make(map[string]string, len(databaseSettingNames))
	for _, key := range databaseSettingNames {
		sources[key] = base
		for _, path := range files {
			layer, readErr := readSettingLayer(path)
			if readErr != nil {
				if path == base {
					return readErr
				}
				return fmt.Errorf("read database settings source %s: %w", path, readErr)
			}
			if settingValue(layer, key) != nil {
				sources[key] = path
			}
		}
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	_, err = readDatabaseSecretMap(secretsPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(secretsPath, []byte("{}\n"), 0600); err != nil {
			return fmt.Errorf("create secrets file: %w", err)
		}
	}
	for _, key := range []string{"db.password", "db.token"} {
		value, present := values[key]
		if !present {
			continue
		}
		if value == nil || value == "" {
			if err := removeDatabaseSecret(secretsPath, key); err != nil {
				return err
			}
			continue
		}
		text, ok := value.(string)
		if !ok {
			return fmt.Errorf("%s must be a string", key)
		}
		if err := writeSecretValue(secretsPath, databaseSecretNames[key], text); err != nil {
			return fmt.Errorf("write %s in secrets.yml: %w", key, err)
		}
	}
	urlValue, urlPresent := values["db.url"]
	if urlPresent {
		text, _ := urlValue.(string)
		if databaseURLHasCredential(text) {
			for _, path := range files {
				if err := removeSetting(path, "db.url"); err != nil {
					return fmt.Errorf("remove credential-bearing db.url from %s: %w", path, err)
				}
			}
			if err := writeSecretValue(secretsPath, databaseSecretNames["db.url"], text); err != nil {
				return fmt.Errorf("write credential-bearing db.url in secrets.yml: %w", err)
			}
		} else {
			if err := removeDatabaseSecret(secretsPath, "db.url"); err != nil {
				return err
			}
			if text != "" {
				if err := writeSetting(sources["db.url"], "db.url", text); err != nil {
					return fmt.Errorf("write db.url in %s: %w", sources["db.url"], err)
				}
			}
		}
	}
	for _, key := range databaseSettingNames {
		value, present := values[key]
		if !present || key == "db.url" && databaseURLHasCredential(fmt.Sprint(value)) {
			continue
		}
		if value == nil {
			for _, path := range files {
				if err := removeSetting(path, key); err != nil {
					return fmt.Errorf("remove %s from %s: %w", key, path, err)
				}
			}
			continue
		}
		if key == "db.url" && value == "" {
			for _, path := range files {
				if err := removeSetting(path, key); err != nil {
					return fmt.Errorf("remove %s from %s: %w", key, path, err)
				}
			}
			continue
		}
		if err := writeSetting(sources[key], key, value); err != nil {
			return fmt.Errorf("write %s in %s: %w", key, sources[key], err)
		}
	}
	return nil
}

func readDatabaseSecretMap(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	values := make(map[string]any)
	if err := yaml.Unmarshal(data, &values); err != nil {
		return nil, err
	}
	return values, nil
}

func removeDatabaseSecret(path, key string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return err
	}
	if len(document.Content) == 0 {
		return nil
	}
	root := document.Content[0]
	database := mappingValue(root, "db")
	if database == nil {
		return nil
	}
	removeMappingValue(database, strings.TrimPrefix(key, "db."))
	return writeYAMLNode(path, &document)
}

func databaseURLHasCredential(value string) bool {
	parsed, err := url.Parse(value)
	if err == nil && parsed.User != nil {
		return true
	}
	for _, item := range strings.FieldsFunc(value, func(character rune) bool { return character == ';' || character == ' ' }) {
		key, _, ok := strings.Cut(item, "=")
		if ok && (strings.EqualFold(key, "password") || strings.EqualFold(key, "pwd")) {
			return true
		}
	}
	return false
}
