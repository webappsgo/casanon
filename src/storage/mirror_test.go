package storage

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReplaceMirrorTableReplacesRowsAndCommitsMetadata(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(dir, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := remote.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	localRead, localWrite, err := openPair(filepath.Join(dir, "cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := localRead.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	t.Cleanup(func() {
		if err := localWrite.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	for _, db := range []*sql.DB{remote, localWrite} {
		if _, err := db.ExecContext(ctx, `CREATE TABLE records (id TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := localWrite.ExecContext(ctx, `CREATE TABLE cache_meta (table_name TEXT PRIMARY KEY, synced_at TEXT NOT NULL, watermark TEXT NOT NULL DEFAULT '', dirty INTEGER NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := localWrite.ExecContext(ctx, `INSERT INTO records (id, value, updated_at) VALUES ('stale', 'old', '2020-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.ExecContext(ctx, `INSERT INTO records (id, value, updated_at) VALUES ('fresh', 'new', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	store := &Store{mirror: &localMirror{db: localWrite}}
	if err := store.replaceMirrorTable(ctx, remote, "srv_", "records"); err != nil {
		t.Fatalf("replaceMirrorTable() error = %v", err)
	}
	var count int
	if err := localRead.QueryRowContext(ctx, `SELECT COUNT(*) FROM records`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("local row count = %d, want 1", count)
	}
	var value, watermark string
	if err := localRead.QueryRowContext(ctx, `SELECT value FROM records WHERE id = 'fresh'`).Scan(&value); err != nil {
		t.Fatal(err)
	}
	if value != "new" {
		t.Fatalf("mirrored value = %q, want new", value)
	}
	if err := localRead.QueryRowContext(ctx, `SELECT watermark FROM cache_meta WHERE table_name = 'records'`).Scan(&watermark); err != nil {
		t.Fatal(err)
	}
	if watermark != "2026-01-01T00:00:00Z" {
		t.Fatalf("watermark = %q", watermark)
	}
}

func openJournalTestDB(t *testing.T) (*sql.DB, *sql.DB) {
	t.Helper()
	read, write, err := openPair(filepath.Join(t.TempDir(), "cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`CREATE TABLE mirror_state (id INTEGER PRIMARY KEY CHECK (id = 1), ready INTEGER NOT NULL DEFAULT 0, synced_at TEXT NOT NULL DEFAULT '', dirty INTEGER NOT NULL DEFAULT 0, syncing INTEGER NOT NULL DEFAULT 0, degraded INTEGER NOT NULL DEFAULT 0)`,
		`INSERT INTO mirror_state (id, ready, syncing) VALUES (1, 1, 0)`,
		`CREATE TABLE journal_records (tenant_id TEXT NOT NULL, id INTEGER NOT NULL, value TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY (tenant_id, id))`,
	} {
		if _, err := write.Exec(statement); err != nil {
			_ = read.Close()
			_ = write.Close()
			t.Fatal(err)
		}
	}
	if err := ensureMirrorJournal(context.Background(), write); err != nil {
		_ = read.Close()
		_ = write.Close()
		t.Fatal(err)
	}
	if err := installMirrorJournalTriggers(context.Background(), write, "journal_records"); err != nil {
		_ = read.Close()
		_ = write.Close()
		t.Fatal(err)
	}
	return read, write
}

func TestMirrorJournalCapturesInsertUpdateDeleteRowImages(t *testing.T) {
	ctx := context.Background()
	read, write := openJournalTestDB(t)
	t.Cleanup(func() {
		if err := read.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	t.Cleanup(func() {
		if err := write.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	if _, err := write.ExecContext(ctx, `INSERT INTO journal_records (tenant_id, id, value, updated_at) VALUES ('tenant-a', 7, 'first', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := write.ExecContext(ctx, `UPDATE journal_records SET value = 'second', updated_at = '2026-01-02T00:00:00Z' WHERE tenant_id = 'tenant-a' AND id = 7`); err != nil {
		t.Fatal(err)
	}
	if _, err := write.ExecContext(ctx, `DELETE FROM journal_records WHERE tenant_id = 'tenant-a' AND id = 7`); err != nil {
		t.Fatal(err)
	}
	rows, err := read.QueryContext(ctx, `SELECT op, row_key, row_data, base_updated_at, new_updated_at, base_row, written_at FROM mirror_journal ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := rows.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	wantOps := []string{"insert", "update", "delete"}
	for index, want := range wantOps {
		if !rows.Next() {
			t.Fatalf("journal row %d missing: %v", index, rows.Err())
		}
		var op, rowKey, writtenAt string
		var rowData, baseUpdated, newUpdated, baseRow sql.NullString
		if err := rows.Scan(&op, &rowKey, &rowData, &baseUpdated, &newUpdated, &baseRow, &writtenAt); err != nil {
			t.Fatal(err)
		}
		if op != want || writtenAt == "" || !strings.HasSuffix(writtenAt, "Z") {
			t.Fatalf("journal row %d = op %q written_at %q", index, op, writtenAt)
		}
		var key map[string]any
		if err := json.Unmarshal([]byte(rowKey), &key); err != nil {
			t.Fatal(err)
		}
		if key["tenant_id"] != "tenant-a" || key["id"] != float64(7) {
			t.Fatalf("composite row key = %#v", key)
		}
		switch op {
		case "insert":
			if rowData.String == "" || baseRow.Valid || baseUpdated.Valid || newUpdated.String != "2026-01-01T00:00:00Z" {
				t.Fatalf("insert journal values = %#v %#v %#v %#v", rowData, baseRow, baseUpdated, newUpdated)
			}
		case "update":
			if !strings.Contains(rowData.String, "second") || !strings.Contains(baseRow.String, "first") || baseUpdated.String != "2026-01-01T00:00:00Z" || newUpdated.String != "2026-01-02T00:00:00Z" {
				t.Fatalf("update journal values = %#v %#v %#v %#v", rowData, baseRow, baseUpdated, newUpdated)
			}
		case "delete":
			if rowData.Valid || !strings.Contains(baseRow.String, "second") || baseUpdated.String != "2026-01-02T00:00:00Z" || newUpdated.Valid {
				t.Fatalf("delete journal values = %#v %#v %#v %#v", rowData, baseRow, baseUpdated, newUpdated)
			}
		}
	}
	if rows.Next() {
		t.Fatal("unexpected extra journal row")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

func TestMirrorJournalRollsBackWithDataTransaction(t *testing.T) {
	ctx := context.Background()
	read, write := openJournalTestDB(t)
	t.Cleanup(func() {
		if err := read.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	t.Cleanup(func() {
		if err := write.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	tx, err := write.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO journal_records (tenant_id, id, value, updated_at) VALUES ('tenant-a', 8, 'rolled-back', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	var rows, journal int
	if err := read.QueryRowContext(ctx, `SELECT COUNT(*) FROM journal_records`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if err := read.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&journal); err != nil {
		t.Fatal(err)
	}
	if rows != 0 || journal != 0 {
		t.Fatalf("rollback left rows=%d journal=%d", rows, journal)
	}
}

func TestMirrorJournalSnapshotSuppression(t *testing.T) {
	ctx := context.Background()
	read, write := openJournalTestDB(t)
	t.Cleanup(func() {
		if err := read.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	t.Cleanup(func() {
		if err := write.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	if _, err := write.ExecContext(ctx, `UPDATE mirror_state SET syncing = 1 WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := write.ExecContext(ctx, `INSERT INTO journal_records (tenant_id, id, value, updated_at) VALUES ('tenant-a', 9, 'snapshot', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := read.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("snapshot copy generated %d journal rows", count)
	}
}

func TestMirrorJournalPersistsAcrossRestart(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "cache.db")
	read, write, err := openPair(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`CREATE TABLE mirror_state (id INTEGER PRIMARY KEY CHECK (id = 1), ready INTEGER NOT NULL DEFAULT 0, synced_at TEXT NOT NULL DEFAULT '', dirty INTEGER NOT NULL DEFAULT 0, syncing INTEGER NOT NULL DEFAULT 0, degraded INTEGER NOT NULL DEFAULT 0)`,
		`INSERT INTO mirror_state (id, ready, syncing) VALUES (1, 1, 0)`,
		`CREATE TABLE journal_records (tenant_id TEXT NOT NULL, id INTEGER NOT NULL, value TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY (tenant_id, id))`,
	} {
		if _, err := write.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := ensureMirrorJournal(ctx, write); err != nil {
		t.Fatal(err)
	}
	if err := installMirrorJournalTriggers(ctx, write, "journal_records"); err != nil {
		t.Fatal(err)
	}
	if _, err := write.ExecContext(ctx, `INSERT INTO journal_records (tenant_id, id, value, updated_at) VALUES ('tenant-a', 10, 'persisted', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if err := read.Close(); err != nil {
		t.Fatal(err)
	}
	if err := write.Close(); err != nil {
		t.Fatal(err)
	}
	read, write, err = openPair(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := read.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	t.Cleanup(func() {
		if err := write.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	var value string
	if err := read.QueryRowContext(ctx, `SELECT row_data FROM mirror_journal WHERE seq = 1`).Scan(&value); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(value, "persisted") {
		t.Fatalf("persisted journal row_data = %q", value)
	}
}

func TestMirrorJournalNeverStoresApplicationSecret(t *testing.T) {
	ctx := context.Background()
	read, write, err := openPair(filepath.Join(t.TempDir(), "cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := read.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	t.Cleanup(func() {
		if err := write.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	for _, statement := range []string{
		`CREATE TABLE mirror_state (id INTEGER PRIMARY KEY CHECK (id = 1), ready INTEGER NOT NULL DEFAULT 0, synced_at TEXT NOT NULL DEFAULT '', dirty INTEGER NOT NULL DEFAULT 0, syncing INTEGER NOT NULL DEFAULT 0, degraded INTEGER NOT NULL DEFAULT 0)`,
		`INSERT INTO mirror_state (id, ready, syncing, degraded) VALUES (1, 1, 0, 0)`,
		`CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL, updated_at TEXT NOT NULL)`,
	} {
		if _, err := write.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := ensureMirrorJournal(ctx, write); err != nil {
		t.Fatal(err)
	}
	if err := installMirrorJournalTriggers(ctx, write, "app_secrets"); err != nil {
		t.Fatal(err)
	}
	const secret = "never-journal-this-secret-4c3c6fa7"
	if _, err := write.ExecContext(ctx, `INSERT INTO app_secrets (name, value, version, updated_at) VALUES ('test', ?, 1, '2026-01-01T00:00:00Z')`, secret); err != nil {
		t.Fatal(err)
	}
	if _, err := write.ExecContext(ctx, `UPDATE app_secrets SET value = 'replacement-secret' WHERE name = 'test'`); err != nil {
		t.Fatal(err)
	}
	if _, err := write.ExecContext(ctx, `DELETE FROM app_secrets WHERE name = 'test'`); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := read.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal WHERE COALESCE(row_key, '') LIKE '%' || ? || '%' OR COALESCE(row_data, '') LIKE '%' || ? || '%' OR COALESCE(base_row, '') LIKE '%' || ? || '%'`, secret, secret, secret).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("journal contains %d rows with the plaintext secret", count)
	}
	if err := write.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("application secret mutations created %d journal rows", count)
	}
	if _, err := write.ExecContext(ctx, `UPDATE mirror_state SET degraded = 1 WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := write.ExecContext(ctx, `INSERT INTO app_secrets (name, value, version, updated_at) VALUES ('blocked', ?, 1, '2026-01-01T00:00:00Z')`, secret); err == nil {
		t.Fatal("application secret mutation succeeded while degraded")
	}
	if _, err := write.ExecContext(ctx, `UPDATE mirror_state SET syncing = 1 WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := write.ExecContext(ctx, `INSERT INTO app_secrets (name, value, version, updated_at) VALUES ('snapshot', ?, 1, '2026-01-01T00:00:00Z')`, secret); err != nil {
		t.Fatalf("snapshot secret refresh was blocked: %v", err)
	}
}

func TestMirrorJournalTriggerRejectsUnknownOperation(t *testing.T) {
	_, err := mirrorJournalTriggerSQL("records", "trigger", "upsert", []mirrorJournalColumn{{name: "id", declaredType: "TEXT", primaryOrder: 1}}, []mirrorJournalColumn{{name: "id", declaredType: "TEXT", primaryOrder: 1}})
	if err == nil {
		t.Fatal("unknown trigger operation was accepted")
	}
}

func TestCheckDatabaseRoutesWritesToMirrorAfterRemoteProbeFailure(t *testing.T) {
	ctx := context.Background()
	remote, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Close(); err != nil {
		t.Fatal(err)
	}
	mirrorRead, mirrorWrite := openJournalTestDB(t)
	store := &Store{
		serverRead:  remote,
		serverWrite: remote,
		usersRead:   remote,
		usersWrite:  remote,
		remote:      true,
		driver:      "postgres",
		active:      databaseHandles{serverRead: remote, serverWrite: remote, usersRead: remote, usersWrite: remote},
		mirror:      &localMirror{db: mirrorWrite, readDB: mirrorRead, path: "cache.db"},
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	if err := store.CheckDatabase(ctx); !errors.Is(err, ErrDatabaseDegraded) {
		t.Fatalf("CheckDatabase() error = %v, want degraded sentinel", err)
	}
	if !store.IsDegraded() {
		t.Fatal("store did not mark mirror state degraded")
	}
	if _, err := store.dbHandles().serverWrite.ExecContext(ctx, `INSERT INTO journal_records (tenant_id, id, value, updated_at) VALUES ('tenant-a', 21, 'routed', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("write routed to local mirror: %v", err)
	}
	var journaled int
	if err := mirrorRead.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal WHERE table_name = 'journal_records'`).Scan(&journaled); err != nil {
		t.Fatal(err)
	}
	if journaled != 1 {
		t.Fatalf("journal rows = %d, want 1", journaled)
	}
}

func TestProbeDatabaseSwitchesBeforeRequestWhenRemoteIsUnavailable(t *testing.T) {
	ctx := context.Background()
	remote, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Close(); err != nil {
		t.Fatal(err)
	}
	mirrorRead, mirrorWrite := openJournalTestDB(t)
	t.Cleanup(func() {
		if err := mirrorRead.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	t.Cleanup(func() {
		if err := mirrorWrite.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	store := &Store{
		serverRead: remote, serverWrite: remote, usersRead: remote, usersWrite: remote,
		remote: true, driver: "postgres",
		active: databaseHandles{serverRead: remote, serverWrite: remote, usersRead: remote, usersWrite: remote},
		mirror: &localMirror{db: mirrorWrite, readDB: mirrorRead, path: "cache.db"},
	}
	if err := store.ProbeDatabase(ctx); !errors.Is(err, ErrDatabaseDegraded) {
		t.Fatalf("ProbeDatabase() error = %v, want degraded sentinel", err)
	}
	if !store.IsDegraded() || store.dbHandles().serverWrite != mirrorWrite {
		t.Fatal("probe did not activate the local mirror before request handling")
	}
}

func TestUnavailableRemoteStoreAllowsMaintenanceStartupAndRetries(t *testing.T) {
	ctx := context.Background()
	store := unavailableRemoteStore(t.TempDir(), filepath.Join(t.TempDir(), "cache.db"), DatabaseOptions{}, "postgres", func(context.Context) (databaseHandles, error) {
		return databaseHandles{}, errors.New("remote unavailable")
	})
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	if _, err := store.SetupComplete(ctx); err == nil {
		t.Fatal("database-dependent setup unexpectedly succeeded without a remote")
	}
	if err := store.CheckDatabase(ctx); err == nil {
		t.Fatal("database reconnect unexpectedly succeeded")
	}
}

func TestCheckDatabaseDoesNotReturnToPrimaryWithPendingJournal(t *testing.T) {
	ctx := context.Background()
	remote, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := remote.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	mirrorRead, mirrorWrite := openJournalTestDB(t)
	t.Cleanup(func() {
		if err := mirrorRead.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	t.Cleanup(func() {
		if err := mirrorWrite.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	if _, err := mirrorWrite.ExecContext(ctx, `INSERT INTO journal_records (tenant_id, id, value, updated_at) VALUES ('tenant-a', 22, 'pending', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	store := &Store{
		serverRead:  remote,
		serverWrite: remote,
		usersRead:   remote,
		usersWrite:  remote,
		remote:      true,
		driver:      "postgres",
		active:      databaseHandles{serverRead: mirrorRead, serverWrite: mirrorWrite, usersRead: mirrorRead, usersWrite: mirrorWrite},
		mirror:      &localMirror{db: mirrorWrite, readDB: mirrorRead, path: "cache.db"},
	}
	if _, err := mirrorWrite.ExecContext(ctx, `UPDATE mirror_state SET degraded = 1 WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if err := store.CheckDatabase(ctx); err == nil {
		t.Fatal("CheckDatabase() unexpectedly recovered with an unsupported pending replay")
	}
	if got := store.dbHandles().serverRead; got != mirrorRead {
		t.Fatal("store returned to the primary while journal entries were pending")
	}
}

func TestOpenStoreFromCompletedMirrorWhenPrimaryIsUnavailable(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "cache.db")
	read, write, err := openPair(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	cacheStore := &Store{serverRead: read, serverWrite: write, usersRead: read, usersWrite: write, driver: "sqlite"}
	if err := cacheStore.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`CREATE TABLE cache_meta (table_name TEXT PRIMARY KEY, synced_at TEXT NOT NULL, watermark TEXT NOT NULL DEFAULT '', dirty INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE mirror_state (id INTEGER PRIMARY KEY CHECK (id = 1), ready INTEGER NOT NULL DEFAULT 0, synced_at TEXT NOT NULL DEFAULT '', dirty INTEGER NOT NULL DEFAULT 0, syncing INTEGER NOT NULL DEFAULT 0, degraded INTEGER NOT NULL DEFAULT 0)`,
		`INSERT INTO mirror_state (id, ready, synced_at, dirty, syncing, degraded) VALUES (1, 1, '2026-01-01T00:00:00Z', 0, 0, 0)`,
	} {
		if _, err := write.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := ensureMirrorJournal(ctx, write); err != nil {
		t.Fatal(err)
	}
	if err := read.Close(); err != nil {
		t.Fatal(err)
	}
	if err := write.Close(); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	for index := range key {
		key[index] = byte(index + 1)
	}
	connect := func(context.Context) (databaseHandles, error) {
		return databaseHandles{}, errors.New("remote unavailable")
	}
	store, err := openStoreFromLocalMirror(ctx, dir, cachePath, DatabaseOptions{EncryptionKey: key, CacheSyncInterval: time.Hour}, "postgres", connect)
	if err != nil {
		t.Fatalf("openStoreFromLocalMirror() error = %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	if !store.IsDegraded() {
		t.Fatal("store did not start in degraded mirror mode")
	}
	var count int
	if err := store.dbHandles().usersRead.QueryRowContext(ctx, `SELECT COUNT(*) FROM admins`).Scan(&count); err != nil {
		t.Fatalf("read routed to mirror: %v", err)
	}
}

func TestRemoteMirrorTableQueryPreservesPrefixScope(t *testing.T) {
	for _, prefix := range []string{"srv_", "usr_"} {
		query, err := remoteMirrorTableQuery("postgres", prefix)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(query, "'"+prefix+"'") {
			t.Errorf("query %q does not filter prefix %q", query, prefix)
		}
	}
}

func TestReplaceMirrorEncryptsApplicationSecrets(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(dir, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := remote.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	localRead, localWrite, err := openPair(filepath.Join(dir, "cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := localRead.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	t.Cleanup(func() {
		if err := localWrite.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	for _, db := range []*sql.DB{remote, localWrite} {
		if _, err := db.ExecContext(ctx, `CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := localWrite.ExecContext(ctx, `CREATE TABLE cache_meta (table_name TEXT PRIMARY KEY, synced_at TEXT NOT NULL, watermark TEXT NOT NULL DEFAULT '', dirty INTEGER NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	const secret = "a-secret-application-value"
	if _, err := remote.ExecContext(ctx, `INSERT INTO app_secrets (name, value, version, updated_at) VALUES ('csrf', ?, 1, '2026-01-01T00:00:00Z')`, secret); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	store := &Store{mirror: &localMirror{db: localWrite, key: key}}
	if err := store.replaceMirrorTable(ctx, remote, "srv_", "app_secrets"); err != nil {
		t.Fatalf("replaceMirrorTable() error = %v", err)
	}
	var stored string
	if err := localRead.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = 'csrf'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored, "enc:v1:") || strings.Contains(stored, secret) {
		t.Fatalf("mirrored secret is not encrypted: %q", stored)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, "enc:v1:"))
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := decryptAESGCM(key, ciphertext)
	if err != nil || string(plaintext) != secret {
		t.Fatalf("decrypt mirrored secret = %q, error = %v", plaintext, err)
	}
	decoded, err := store.decodeMirrorSecret(stored)
	if err != nil || decoded != secret {
		t.Fatalf("decodeMirrorSecret() = %q, error = %v", decoded, err)
	}
}

func TestPrepareLocalMirrorPathSecuresExistingPaths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "db", "cache.db")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("cache"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := prepareLocalMirrorPath(path); err != nil {
		t.Fatalf("prepareLocalMirrorPath() error = %v", err)
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	fileInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0700 || fileInfo.Mode().Perm() != 0600 {
		t.Fatalf("mirror modes = dir %04o, file %04o", dirInfo.Mode().Perm(), fileInfo.Mode().Perm())
	}
}

func TestEnsureMirrorTablesCompleteRejectsPartialSnapshot(t *testing.T) {
	read, write, err := openPair(filepath.Join(t.TempDir(), "cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := read.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	t.Cleanup(func() {
		if err := write.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	for _, statement := range []string{
		`CREATE TABLE required_one (id TEXT PRIMARY KEY)`,
		`CREATE TABLE required_two (id TEXT PRIMARY KEY)`,
		`CREATE TABLE rate_limits (key TEXT PRIMARY KEY)`,
	} {
		if _, err := write.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	store := &Store{mirror: &localMirror{db: write}}
	if err := store.ensureMirrorTablesComplete(context.Background(), map[string]bool{"required_one": true}); err == nil {
		t.Fatal("partial snapshot unexpectedly passed readiness")
	}
	if err := store.ensureMirrorTablesComplete(context.Background(), map[string]bool{"required_one": true, "required_two": true}); err != nil {
		t.Fatalf("complete snapshot rejected: %v", err)
	}
}

func TestPruneAbsentMirrorTablesRemovesOnlyTrackedTables(t *testing.T) {
	ctx := context.Background()
	read, write, err := openPair(filepath.Join(t.TempDir(), "cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := read.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	t.Cleanup(func() {
		if err := write.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	for _, statement := range []string{
		`CREATE TABLE cache_meta (table_name TEXT PRIMARY KEY, synced_at TEXT NOT NULL, watermark TEXT NOT NULL DEFAULT '', dirty INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE stale_mirror_table (id TEXT PRIMARY KEY)`,
		`CREATE TABLE unmanaged_local_table (id TEXT PRIMARY KEY)`,
		`INSERT INTO cache_meta (table_name, synced_at) VALUES ('stale_mirror_table', '2026-01-01T00:00:00Z')`,
	} {
		if _, err := write.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	store := &Store{mirror: &localMirror{db: write}}
	if err := store.pruneAbsentMirrorTables(ctx, map[string]bool{}); err != nil {
		t.Fatalf("pruneAbsentMirrorTables() error = %v", err)
	}
	var stale, unmanaged int
	if err := read.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'stale_mirror_table'`).Scan(&stale); err != nil {
		t.Fatal(err)
	}
	if err := read.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'unmanaged_local_table'`).Scan(&unmanaged); err != nil {
		t.Fatal(err)
	}
	if stale != 0 || unmanaged != 1 {
		t.Fatalf("table counts after prune = stale %d, unmanaged %d", stale, unmanaged)
	}
}

func TestLocalMirrorStatusExposesRecoveryStateAndFreshness(t *testing.T) {
	ctx := context.Background()
	read, write, err := openPair(filepath.Join(t.TempDir(), "cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := read.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	t.Cleanup(func() {
		if err := write.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	for _, statement := range []string{
		`CREATE TABLE mirror_state (id INTEGER PRIMARY KEY, ready INTEGER, synced_at TEXT, dirty INTEGER, degraded INTEGER, syncing INTEGER)`,
		`INSERT INTO mirror_state VALUES (1, 1, '2026-01-01T00:00:00Z', 0, 1, 1)`,
		`CREATE TABLE mirror_journal (seq INTEGER PRIMARY KEY)`,
		`INSERT INTO mirror_journal VALUES (1)`,
		`CREATE TABLE cache_meta (table_name TEXT PRIMARY KEY, synced_at TEXT NOT NULL, dirty INTEGER NOT NULL)`,
		`INSERT INTO cache_meta VALUES ('records', '2026-01-01T00:00:00Z', 0)`,
	} {
		if _, err := write.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	store := &Store{remote: true, mirror: &localMirror{db: write, readDB: read, path: "cache.db", maxAge: time.Hour}}
	status := store.LocalMirrorStatus(ctx)
	if !status.Degraded || !status.Syncing || !status.Recovering || status.JournalEntries != 1 {
		t.Fatalf("mirror recovery status = %+v", status)
	}
	if store.MirrorTableFresh(ctx, "records") {
		t.Fatal("stale mirror table reported fresh")
	}
	if store.MirrorTableFresh(ctx, "missing") {
		t.Fatal("missing mirror table reported fresh")
	}
}

func TestReadDBForQueryUsesOnlyFreshCleanMirrorTables(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(dir, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := remote.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	localRead, localWrite, err := openPair(filepath.Join(dir, "cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := localRead.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	t.Cleanup(func() {
		if err := localWrite.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	for _, statement := range []string{
		`CREATE TABLE mirror_state (id INTEGER PRIMARY KEY, ready INTEGER, synced_at TEXT, dirty INTEGER, degraded INTEGER, syncing INTEGER)`,
		`INSERT INTO mirror_state VALUES (1, 1, '', 0, 0, 0)`,
		`CREATE TABLE mirror_journal (seq INTEGER PRIMARY KEY)`,
		`CREATE TABLE cache_meta (table_name TEXT PRIMARY KEY, synced_at TEXT NOT NULL, dirty INTEGER NOT NULL)`,
		`CREATE TABLE records (id TEXT PRIMARY KEY, value TEXT)`,
	} {
		if _, err := localWrite.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := localWrite.ExecContext(ctx, `INSERT INTO cache_meta VALUES ('records', ?, 0)`, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	store := &Store{remote: true, driver: "postgres", serverRead: remote, mirror: &localMirror{db: localWrite, readDB: localRead, maxAge: time.Hour}}
	query := `SELECT id FROM records WHERE id = ?`
	if got := store.readDBForQuery(ctx, remote, query); got != localRead {
		t.Fatal("fresh clean table did not route to mirror")
	}
	if _, err := localWrite.ExecContext(ctx, `UPDATE cache_meta SET dirty = 1 WHERE table_name = 'records'`); err != nil {
		t.Fatal(err)
	}
	if got := store.readDBForQuery(ctx, remote, query); got != remote {
		t.Fatal("dirty table did not route to remote")
	}
}

func TestMirrorQueryRowRetriesAgainstRemoteAfterLocalQueryFailure(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(dir, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := remote.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	if _, err := remote.ExecContext(ctx, `CREATE TABLE records (id TEXT PRIMARY KEY, value TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.ExecContext(ctx, `INSERT INTO records (id, value) VALUES ('one', 'remote')`); err != nil {
		t.Fatal(err)
	}
	localRead, localWrite, err := openPair(filepath.Join(dir, "cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := localRead.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	t.Cleanup(func() {
		if err := localWrite.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	for _, statement := range []string{
		`CREATE TABLE mirror_state (id INTEGER PRIMARY KEY, ready INTEGER, synced_at TEXT, dirty INTEGER, degraded INTEGER, syncing INTEGER)`,
		`INSERT INTO mirror_state VALUES (1, 1, '', 0, 0, 0)`,
		`CREATE TABLE mirror_journal (seq INTEGER PRIMARY KEY)`,
		`CREATE TABLE cache_meta (table_name TEXT PRIMARY KEY, synced_at TEXT NOT NULL, dirty INTEGER NOT NULL)`,
	} {
		if _, err := localWrite.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := localWrite.ExecContext(ctx, `INSERT INTO cache_meta VALUES ('records', ?, 0)`, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	store := &Store{remote: true, driver: "postgres", serverRead: remote, mirror: &localMirror{db: localWrite, readDB: localRead, maxAge: time.Hour}}
	var value string
	if err := store.queryRowForQuery(ctx, remote, `SELECT value FROM records WHERE id = ?`, "one").Scan(&value); err != nil {
		t.Fatalf("queryRowForQuery() error = %v", err)
	}
	if value != "remote" {
		t.Fatalf("retried query value = %q, want remote", value)
	}
}

func TestMirrorQueryRowSwitchesAndRetriesAfterRemoteConnectionFailure(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	remote, err := sql.Open("sqlite", filepath.Join(dir, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Close(); err != nil {
		t.Fatal(err)
	}
	localRead, localWrite, err := openPair(filepath.Join(dir, "cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := localRead.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	t.Cleanup(func() {
		if err := localWrite.Close(); err != nil {
			t.Errorf("close resource: %v", err)
		}
	})
	for _, statement := range []string{
		`CREATE TABLE mirror_state (id INTEGER PRIMARY KEY, ready INTEGER, synced_at TEXT, dirty INTEGER, degraded INTEGER, syncing INTEGER)`,
		`INSERT INTO mirror_state VALUES (1, 1, '', 0, 0, 0)`,
		`CREATE TABLE mirror_journal (seq INTEGER PRIMARY KEY, table_name TEXT, row_key TEXT, op TEXT, row_data TEXT, base_updated_at TEXT, new_updated_at TEXT, base_row TEXT, written_at TEXT)`,
		`CREATE TABLE cache_meta (table_name TEXT PRIMARY KEY, synced_at TEXT NOT NULL, dirty INTEGER NOT NULL)`,
		`CREATE TABLE records (id TEXT PRIMARY KEY, value TEXT)`,
		`CREATE TABLE audit_log (id INTEGER PRIMARY KEY, category TEXT, action TEXT, actor_type TEXT, actor_id TEXT, actor_ip TEXT, details TEXT)`,
		`INSERT INTO records VALUES ('one', 'cached')`,
	} {
		if _, err := localWrite.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := localWrite.ExecContext(ctx, `INSERT INTO cache_meta VALUES ('records', ?, 0)`, time.Now().UTC().Add(-2*time.Hour).Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	store := &Store{remote: true, driver: "postgres", serverRead: remote, mirror: &localMirror{db: localWrite, readDB: localRead, maxAge: time.Hour}}
	var value string
	if err := store.queryRowForQuery(ctx, remote, `SELECT value FROM records WHERE id = ?`, "one").Scan(&value); err != nil {
		t.Fatalf("queryRowForQuery() error = %v", err)
	}
	if value != "cached" || !store.IsDegraded() {
		t.Fatalf("retried query value=%q degraded=%t", value, store.IsDegraded())
	}
}
