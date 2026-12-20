package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteDatabaseSettingsKeepsSecretsPrivateAndWritesToSourceLayer(t *testing.T) {
	configDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(configDir, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	base := "server:\n  mode: production\ndb:\n  driver: sqlite\n  name: old\n"
	dropIn := "db:\n  host: old-db.example\n  port: 5432\n"
	secrets := "db:\n  password: old-password\n  token: old-token\n  url: postgres://old:old-password@old-db.example/app\n"
	for path, contents := range map[string]string{
		filepath.Join(configDir, "server.yml"):         base,
		filepath.Join(configDir, "server.d", "db.yml"): dropIn,
		filepath.Join(configDir, "secrets.yml"):        secrets,
	} {
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}

	if err := WriteDatabaseSettings(configDir, map[string]any{
		"db.driver": "postgres", "db.url": "postgres://new-user:new-password@db.example/app",
		"db.host": "", "db.port": int64(0), "db.name": "app", "db.username": "",
		"db.sslmode": "require", "db.ssl_ca": "ca.pem", "db.ssl_cert": "client.pem",
		"db.ssl_key": "client-key.pem", "db.password": nil,
	}); err != nil {
		t.Fatalf("WriteDatabaseSettings() error = %v", err)
	}

	baseData, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(baseData), "new-password") || strings.Contains(string(baseData), "old-db.example") {
		t.Fatalf("server.yml contains a credential or stale drop-in value: %s", baseData)
	}
	baseSettings, err := readSettingLayer(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if settingValue(baseSettings, "server.mode") != "production" || settingValue(baseSettings, "db.name") != "app" || settingValue(baseSettings, "db.ssl_ca") != "ca.pem" || settingValue(baseSettings, "db.ssl_cert") != "client.pem" || settingValue(baseSettings, "db.ssl_key") != "client-key.pem" {
		t.Fatalf("server.yml lost unrelated settings or omitted the replacement: %s", baseData)
	}
	dropInData, err := os.ReadFile(filepath.Join(configDir, "server.d", "db.yml"))
	if err != nil {
		t.Fatal(err)
	}
	dropInSettings, err := readSettingLayer(filepath.Join(configDir, "server.d", "db.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if settingValue(dropInSettings, "db.host") != "" || settingValue(dropInSettings, "db.port") != 0 {
		t.Fatalf("database drop-in values were not written to their source: %s", dropInData)
	}
	secretData, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretData), "new-password") || strings.Contains(string(secretData), "old-password") || strings.Contains(string(secretData), "password: old-password") {
		t.Fatalf("secrets.yml did not receive the new credential and clear the old one: %s", secretData)
	}
	if !strings.Contains(string(secretData), "token: old-token") {
		t.Fatalf("omitted token was not preserved: %s", secretData)
	}
	info, err := os.Stat(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml mode = %04o, want 0600", info.Mode().Perm())
	}

	settings, err := ReadDatabaseSettings(configDir)
	if err != nil {
		t.Fatalf("ReadDatabaseSettings() error = %v", err)
	}
	if settings["db.driver"] != "postgres" || settings["db.name"] != "app" || settings["db.password"] != "" || settings["db.url"] != "postgres://new-user:new-password@db.example/app" || settings["db.url_secret"] != true {
		t.Fatalf("effective database settings = %#v", settings)
	}
}

func TestDatabaseURLHasCredential(t *testing.T) {
	for _, value := range []string{
		"postgres://user:secret@db.example/app",
		"Server=db.example;Database=app;Password=secret",
		"host=db.example user=app password=secret",
	} {
		if !databaseURLHasCredential(value) {
			t.Errorf("databaseURLHasCredential(%q) = false", value)
		}
	}
	for _, value := range []string{"postgres://db.example/app", "sqlite", ""} {
		if databaseURLHasCredential(value) {
			t.Errorf("databaseURLHasCredential(%q) = true", value)
		}
	}
}

func TestReadDatabaseSettingsIncludesMirrorAndReplicaConfiguration(t *testing.T) {
	configDir := t.TempDir()
	contents := "db:\n  driver: postgres\n  cache:\n    path: /var/lib/casanon/db/cache.db\n    sync_interval: 45s\n    max_age: 2h\n  replicas:\n    - name: reporting\n      driver: mysql\n      url: mysql://db.example/app\n      read_only: true\n  sync:\n    enabled: false\n    interval: 10s\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}

	settings, err := ReadDatabaseSettings(configDir)
	if err != nil {
		t.Fatalf("ReadDatabaseSettings() error = %v", err)
	}
	if settings["db.cache.path"] != "/var/lib/casanon/db/cache.db" || settings["db.cache.sync_interval"] != "45s" || settings["db.cache.max_age"] != "2h" {
		t.Fatalf("mirror settings = %#v", settings)
	}
	if settings["db.sync.enabled"] != false || settings["db.sync.interval"] != "10s" {
		t.Fatalf("replication sync settings = %#v", settings)
	}
	replicas, ok := settings["db.replicas"].([]any)
	if !ok || len(replicas) != 1 {
		t.Fatalf("replica settings = %#v", settings["db.replicas"])
	}
}

func TestReadDatabaseSettingsInheritsReplicaSyncDefault(t *testing.T) {
	configDir := t.TempDir()
	contents := "db:\n  driver: postgres\n  sync:\n    enabled: false\n  replicas:\n    - name: inherited\n      driver: mysql\n      url: mysql://db.example/app\n    - name: enabled\n      driver: postgres\n      url: postgres://db.example/app\n      sync: true\n    - name: manual\n      driver: mysql\n      url: mysql://db2.example/app\n      sync: false\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := ReadDatabaseSettings(configDir)
	if err != nil {
		t.Fatalf("ReadDatabaseSettings() error = %v", err)
	}
	replicas, ok := settings["db.replicas"].([]any)
	if !ok || len(replicas) != 3 {
		t.Fatalf("replica settings = %#v", settings["db.replicas"])
	}
	want := []bool{false, true, false}
	for index, raw := range replicas {
		replica, ok := raw.(map[string]any)
		if !ok || replica["sync"] != want[index] {
			t.Errorf("replica %d sync = %#v, want %t", index, replica["sync"], want[index])
		}
	}
}

func TestSeedDatabaseSettingsPersistsURLAndCredentialsPrivately(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DATABASE_URL", "postgres://app:secret@db.example/app")
	t.Setenv("DB_TYPE", "mysql")
	if err := SeedDatabaseSettings(configDir); err != nil {
		t.Fatalf("SeedDatabaseSettings() error = %v", err)
	}
	settings, err := ReadDatabaseSettings(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if settings["db.driver"] != "postgres" || settings["db.url"] != "postgres://app:secret@db.example/app" {
		t.Fatalf("seeded settings = %#v", settings)
	}
	serverData, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverData), "secret") {
		t.Fatalf("credential-bearing URL leaked to server.yml: %s", serverData)
	}
	secretData, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretData), "secret") {
		t.Fatalf("credential-bearing URL was not stored in secrets.yml: %s", secretData)
	}
}

func TestSeedDatabaseSettingsDoesNotOverrideSavedSettings(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("db:\n  driver: sqlite\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DB_TYPE", "postgres")
	t.Setenv("DB_HOST", "db.example")
	if err := SeedDatabaseSettings(configDir); err != nil {
		t.Fatalf("SeedDatabaseSettings() error = %v", err)
	}
	settings, err := ReadDatabaseSettings(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if settings["db.driver"] != "sqlite" || settings["db.host"] != "" {
		t.Fatalf("saved settings changed after env seed: %#v", settings)
	}
}

func TestSeedDatabaseSettingsPersistsSeparatePostgresFields(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DB_TYPE", "PostgreSQL")
	t.Setenv("DATABASE_DRIVER", "pgsql")
	t.Setenv("DB_HOST", "unix:///run/postgresql")
	t.Setenv("DB_PORT", "5432")
	t.Setenv("DB_NAME", "appdb")
	t.Setenv("DB_USER", "appuser")
	t.Setenv("DB_PASSWORD", "secret")
	if err := SeedDatabaseSettings(configDir); err != nil {
		t.Fatalf("SeedDatabaseSettings() error = %v", err)
	}
	settings, err := ReadDatabaseSettings(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if settings["db.driver"] != "postgres" || settings["db.host"] != "unix:///run/postgresql" || fmt.Sprint(settings["db.port"]) != "5432" || settings["db.name"] != "appdb" || settings["db.username"] != "appuser" || settings["db.password"] != "secret" {
		t.Fatalf("seeded database settings = %#v", settings)
	}
	serverData, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverData), "secret") {
		t.Fatalf("database password leaked to server.yml: %s", serverData)
	}
	secretData, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretData), "password: secret") {
		t.Fatalf("database password was not stored in secrets.yml: %s", secretData)
	}
}

func TestReadDatabaseSettingsDoesNotDefaultRemoteHostToSQLite(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("db:\n  host: db.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := ReadDatabaseSettings(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if settings["db.driver"] != "" {
		t.Fatalf("driver = %#v, want no driver until DB_TYPE is configured", settings["db.driver"])
	}
}

func TestNormalizeLibSQLURLTokenMovesCredentialToSecrets(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("db:\n  driver: libsql\n  url: 'libsql://db.example?authToken=url-token&region=us-east'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := NormalizeLibSQLURLToken(configDir); err != nil {
		t.Fatalf("NormalizeLibSQLURLToken() error = %v", err)
	}
	settings, err := ReadDatabaseSettings(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if settings["db.url"] != "libsql://db.example" || settings["db.token"] != "url-token" {
		t.Fatal("libSQL URL token was not moved to the separate database secret")
	}
	serverData, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverData), "url-token") || strings.Contains(string(serverData), "authToken") {
		t.Fatal("libSQL URL token remained in server.yml")
	}
	secretData, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretData), "token: url-token") {
		t.Fatal("libSQL URL token was not saved in secrets.yml")
	}
}

func TestNormalizeLibSQLURLTokenPreservesConfiguredToken(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("db:\n  driver: libsql\n  url: libsql://db.example?jwt=url-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("db:\n  token: configured-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := NormalizeLibSQLURLToken(configDir); err != nil {
		t.Fatalf("NormalizeLibSQLURLToken() error = %v", err)
	}
	settings, err := ReadDatabaseSettings(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if settings["db.url"] != "libsql://db.example" || settings["db.token"] != "configured-token" {
		t.Fatal("configured libSQL token did not take precedence over the URL token")
	}
}

func TestNormalizeLibSQLURLTokenUsesStableAliasPrecedence(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("db:\n  driver: libsql\n  url: 'libsql://db.example?jwt=jwt-token&auth_token=underscore-token&authToken=camel-token'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := NormalizeLibSQLURLToken(configDir); err != nil {
		t.Fatalf("NormalizeLibSQLURLToken() error = %v", err)
	}
	settings, err := ReadDatabaseSettings(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if settings["db.token"] != "camel-token" || settings["db.url"] != "libsql://db.example" {
		t.Fatalf("normalized settings = token %q, URL %q; want authToken precedence and all aliases removed", settings["db.token"], settings["db.url"])
	}
}

func TestNormalizeLibSQLURLTokenDiscardsUnsupportedQueryOptions(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("db:\n  driver: libsql\n  url: 'libsql://db.example?authToken=url-token&region=us-east&tls=true'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := NormalizeLibSQLURLToken(configDir); err != nil {
		t.Fatalf("NormalizeLibSQLURLToken() error = %v", err)
	}
	settings, err := ReadDatabaseSettings(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if settings["db.url"] != "libsql://db.example" || settings["db.token"] != "url-token" {
		t.Fatalf("normalized settings = token %q, URL %q; want only the URL token moved to secrets", settings["db.token"], settings["db.url"])
	}
}
