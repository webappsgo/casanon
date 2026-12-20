package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupSettingsUseDefaultsAndPersistToSupplyingLayer(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "server.yml")
	if err := os.WriteFile(base, []byte("scheduler:\n  backup_daily:\n    enabled: true\n    schedule: '0 2 * * *'\nbackup:\n  retention:\n    max_backups: 1\n    max_total_size: 10%\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "server.d", "20-backup.yml"), []byte("backup:\n  retention:\n    keep_weekly: 2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := ReadBackupSettings(root)
	if err != nil {
		t.Fatal(err)
	}
	backup := nestedMap(settings, "backup")
	retention := nestedMap(backup, "retention")
	if backup["enabled"] != true || backup["hourly_enabled"] != false || backup["schedule"] != "0 2 * * *" || retention["keep_weekly"] != 2 {
		t.Fatalf("effective backup settings = %#v", settings)
	}
	values := map[string]any{"backup.retention.keep_weekly": 3, "scheduler.backup_hourly.enabled": true}
	if err := WriteBackupSettings(root, nil, values); err != nil {
		t.Fatal(err)
	}
	sources, err := ServerSettingSources(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sources["backup.retention.keep_weekly"] != filepath.Join(root, "server.d", "20-backup.yml") || sources["scheduler.backup_hourly.enabled"] != base {
		t.Fatalf("backup setting sources = %#v", sources)
	}
}

func TestLoadGeneratesAtRestEncryptionKey(t *testing.T) {
	configDir := t.TempDir()
	cfg, err := Load([]string{"--config", configDir}, BuildInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SecurityEncryptionKeyVersion != 1 {
		t.Fatalf("encryption key version = %d, want 1", cfg.SecurityEncryptionKeyVersion)
	}
	data, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "encryption_key:") || !strings.Contains(string(data), "encryption_key_version: 1") {
		t.Fatal("startup did not persist the data-at-rest encryption key and version")
	}
}
