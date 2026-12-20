package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLetsEncryptDNSCredentialsAreEncryptedAndReplaceable(t *testing.T) {
	configDir := t.TempDir()
	secretsPath := filepath.Join(configDir, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("security:\n  encryption_key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := SaveLetsEncryptDNSCredentials(configDir, map[string]string{"CF_DNS_API_TOKEN": "private-token", "CF_API_EMAIL": "admin@example.test"}); err != nil {
		t.Fatalf("save DNS credentials: %v", err)
	}
	contents, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(contents), "private-token") || !strings.Contains(string(contents), "enc:v1:") {
		t.Fatalf("credentials were not encrypted at rest: %s", contents)
	}
	credentials, err := ReadLetsEncryptDNSCredentials(configDir)
	if err != nil || credentials["CF_DNS_API_TOKEN"] != "private-token" || credentials["CF_API_EMAIL"] != "admin@example.test" {
		t.Fatalf("read DNS credentials = %#v, err = %v", credentials, err)
	}
	if err := SaveLetsEncryptDNSCredentials(configDir, map[string]string{"DO_AUTH_TOKEN": "replacement"}); err != nil {
		t.Fatalf("replace DNS credentials: %v", err)
	}
	credentials, err = ReadLetsEncryptDNSCredentials(configDir)
	if err != nil || len(credentials) != 1 || credentials["DO_AUTH_TOKEN"] != "replacement" {
		t.Fatalf("replaced DNS credentials = %#v, err = %v", credentials, err)
	}
}

func TestReadLetsEncryptDNSCredentialsMigratesPlaintext(t *testing.T) {
	configDir := t.TempDir()
	secretsPath := filepath.Join(configDir, "secrets.yml")
	contents := "security:\n  encryption_key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nssl:\n  letsencrypt:\n    dns_credentials:\n      CF_DNS_API_TOKEN: legacy-token\n"
	if err := os.WriteFile(secretsPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	credentials, err := ReadLetsEncryptDNSCredentials(configDir)
	if err != nil || credentials["CF_DNS_API_TOKEN"] != "legacy-token" {
		t.Fatalf("read migrated DNS credentials = %#v, err = %v", credentials, err)
	}
	updated, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(updated), "legacy-token") || !strings.Contains(string(updated), "enc:v1:") {
		t.Fatalf("plaintext DNS credential was not migrated: %s", updated)
	}
}

func TestMigrateLetsEncryptDNSCredentialsRemovesPlaintextConfig(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("security:\n  encryption_key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n"), 0600); err != nil {
		t.Fatal(err)
	}
	serverPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(serverPath, []byte("ssl:\n  letsencrypt:\n    dns_credentials:\n      CF_DNS_API_TOKEN: legacy-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	merged := map[string]any{"ssl": map[string]any{"letsencrypt": map[string]any{"dns_credentials": map[string]any{"CF_DNS_API_TOKEN": "legacy-token"}}}}
	if err := migrateLetsEncryptDNSCredentials(configDir, merged); err != nil {
		t.Fatalf("migrate DNS credentials: %v", err)
	}
	contents, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(contents), "legacy-token") || strings.Contains(string(contents), "dns_credentials") {
		t.Fatalf("plaintext credentials remain in server.yml: %s", contents)
	}
	credentials, err := ReadLetsEncryptDNSCredentials(configDir)
	if err != nil || credentials["CF_DNS_API_TOKEN"] != "legacy-token" {
		t.Fatalf("migrated credentials = %#v, err = %v", credentials, err)
	}
}
