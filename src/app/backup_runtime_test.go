package app

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/backup"
)

func TestSQLiteBackupSourceUsesDriverAndLegacyContents(t *testing.T) {
	for _, test := range []struct {
		name     string
		manifest backup.Manifest
		want     bool
	}{
		{name: "explicit sqlite", manifest: backup.Manifest{SourceDriver: "sqlite"}, want: true},
		{name: "sqlite alias", manifest: backup.Manifest{SourceDriver: "sqlite3"}, want: true},
		{name: "explicit postgres", manifest: backup.Manifest{SourceDriver: "postgres", Contents: []string{"server.db", "users.db"}}},
		{name: "legacy sqlite", manifest: backup.Manifest{Contents: []string{"server.db", "users.db"}}, want: true},
		{name: "missing user database", manifest: backup.Manifest{Contents: []string{"server.db"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := sqliteBackupSource(test.manifest); got != test.want {
				t.Fatalf("sqliteBackupSource() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestBackupRestoreOperationPersistsAndMarksInterruptedRun(t *testing.T) {
	dataDir := t.TempDir()
	updated := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	if err := writeBackupRestoreOperation(dataDir, "restoring", "", updated); err != nil {
		t.Fatal(err)
	}
	status, err := recoverBackupRestoreOperation(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if status["state"] != "interrupted" || !backupRestoreRequiresMaintenance(status) {
		t.Fatalf("interrupted restore state = %#v", status)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "backup-restore-operation.json")); err != nil {
		t.Fatalf("restore operation state was not persisted: %v", err)
	}
}
