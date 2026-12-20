package app

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCleanupSecurityFilesUsesConfiguredRetentionWindows(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	backupDir := filepath.Join(root, "backup")
	securityDir := filepath.Join(configDir, "security")
	premigrationDir := filepath.Join(backupDir, "premigration")
	for _, dir := range []string{securityDir, premigrationDir} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, time.December, 16, 12, 0, 0, 0, time.UTC)
	retiredKey := filepath.Join(securityDir, "pgp.priv.old.asc.enc")
	oldSnapshot := filepath.Join(premigrationDir, "server.db.20261208T120000Z.db")
	newSnapshot := filepath.Join(premigrationDir, "server.db.20261210T120000Z.db")
	otherFile := filepath.Join(premigrationDir, "notes.txt")
	for _, path := range []string{retiredKey, oldSnapshot, newSnapshot, otherFile} {
		if err := os.WriteFile(path, []byte("generated data"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chtimes(retiredKey, now.Add(-31*24*time.Hour), now.Add(-31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(oldSnapshot, now.Add(-8*24*time.Hour), now.Add(-8*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(newSnapshot, now.Add(-6*24*time.Hour), now.Add(-6*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(otherFile, now.Add(-30*24*time.Hour), now.Add(-30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}

	if err := cleanupSecurityFiles(configDir, backupDir, now); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{retiredKey, oldSnapshot} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("expired file %q remains or could not be inspected: %v", path, err)
		}
	}
	for _, path := range []string{newSnapshot, otherFile} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("file outside the retention rule was removed: %q: %v", path, err)
		}
	}
}

func TestCleanupSecurityFilesSkipsMissingDirectories(t *testing.T) {
	if err := cleanupSecurityFiles(filepath.Join(t.TempDir(), "missing-config"), filepath.Join(t.TempDir(), "missing-backup"), time.Now()); err != nil {
		t.Fatalf("cleanup with missing configured directories: %v", err)
	}
}
