package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestStageAndPromoteSecurityEncryptionKey(t *testing.T) {
	configDir := t.TempDir()
	secretsPath := filepath.Join(configDir, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("security:\n  encryption_key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n  encryption_key_version: 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	newKey := make([]byte, 32)
	for index := range newKey {
		newKey[index] = 2
	}
	if err := StageSecurityEncryptionKey(configDir, newKey, 2); err != nil {
		t.Fatalf("stage encryption key: %v", err)
	}
	stagedKey, version, found, err := StagedSecurityEncryptionKey(configDir)
	if err != nil || !found || version != 2 || string(stagedKey) != string(newKey) {
		t.Fatalf("staged key = %x, version = %d, found = %t, err = %v", stagedKey, version, found, err)
	}
	current, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(current), "AgICAg") {
		t.Fatal("staging activated the new key before promotion")
	}
	if err := PromoteStagedSecrets(configDir); err != nil {
		t.Fatalf("promote staged secrets: %v", err)
	}
	loaded, _, found, err := StagedSecurityEncryptionKey(configDir)
	if err != nil || found || loaded != nil {
		t.Fatalf("staged file remains after promotion: key=%x found=%t err=%v", loaded, found, err)
	}
	updated, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updated), "encryption_key_version: 2") || !strings.Contains(string(updated), "encryption_key: AgICAg") {
		t.Fatalf("promoted secrets do not contain the new key and integer version: %s", updated)
	}
}

func TestReencryptSecretFileIsIdempotentAndRejectsUnreadableValues(t *testing.T) {
	configDir := t.TempDir()
	path := filepath.Join(configDir, "secrets.yml")
	oldKey, newKey := make([]byte, 32), make([]byte, 32)
	for index := range oldKey {
		oldKey[index] = 3
		newKey[index] = 4
	}
	encrypted, err := encryptSecret(oldKey, "operator-password")
	if err != nil {
		t.Fatal(err)
	}
	contents := "backup:\n  encryption:\n    password: " + encrypted + "\nserver:\n  name: casanon\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ReencryptSecretFile(path, oldKey, newKey); err != nil {
		t.Fatalf("re-encrypt secrets file: %v", err)
	}
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(updated), "operator-password") || strings.Contains(string(updated), encrypted) {
		t.Fatal("secret value was not replaced with ciphertext under the new key")
	}
	if err := ReencryptSecretFile(path, oldKey, newKey); err != nil {
		t.Fatalf("repeat re-encryption: %v", err)
	}
	var values map[string]any
	if err := yaml.Unmarshal(updated, &values); err != nil {
		t.Fatal(err)
	}
	stored := stringValue(nestedMap(values, "backup", "encryption")["password"])
	plain, err := decryptSecret(newKey, stored)
	if err != nil || plain != "operator-password" {
		t.Fatalf("new-key decryption = %q, err = %v", plain, err)
	}
	corrupt := "backup:\n  encryption:\n    password: enc:v2:secret\n"
	if err := os.WriteFile(path, []byte(corrupt), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ReencryptSecretFile(path, oldKey, newKey); err == nil || strings.Contains(err.Error(), "enc:v2") {
		t.Fatalf("unsupported ciphertext error = %v, want a sanitized error", err)
	}
}
