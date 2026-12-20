package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupPasswordIsEncryptedAtRest(t *testing.T) {
	configDir := t.TempDir()
	secretsPath := filepath.Join(configDir, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("# secrets\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := SaveBackupPassword(configDir, "correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "correct horse battery staple") || !strings.Contains(string(data), "enc:v1:") {
		t.Fatal("backup password was not stored as an encrypted value")
	}
	password, err := ReadBackupPassword(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if password != "correct horse battery staple" {
		t.Fatal("decrypted backup password did not match the saved value")
	}
}

func TestReadBackupPasswordMigratesPlaintext(t *testing.T) {
	configDir := t.TempDir()
	secretsPath := filepath.Join(configDir, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("backup:\n  encryption:\n    password: legacy-value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	password, err := ReadBackupPassword(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if password != "legacy-value" {
		t.Fatal("legacy password was not preserved during migration")
	}
	data, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "legacy-value") || !strings.Contains(string(data), "enc:v1:") || !strings.Contains(string(data), "encryption_key_version: 1") {
		t.Fatal("legacy password migration did not persist the encrypted value and key version")
	}
}

func TestReadBackupPasswordFailsClosedWhenMasterKeyIsInvalid(t *testing.T) {
	configDir := t.TempDir()
	contents := "security:\n  encryption_key: invalid\nbackup:\n  encryption:\n    password: enc:v1:AAAA\n"
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBackupPassword(configDir); err == nil {
		t.Fatal("invalid master key unexpectedly decrypted the backup password")
	}
}
