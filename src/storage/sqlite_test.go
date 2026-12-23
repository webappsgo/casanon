package storage

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoginTokenNamesMigrateAndRemainUnique(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	dbDir := filepath.Join(dataDir, "db")
	if err := os.MkdirAll(dbDir, 0700); err != nil {
		t.Fatal(err)
	}
	legacy, err := sql.Open("sqlite", filepath.Join(dbDir, "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacy.Exec(`CREATE TABLE tokens (id INTEGER PRIMARY KEY AUTOINCREMENT, owner_type TEXT NOT NULL, owner_id INTEGER NOT NULL, name TEXT NOT NULL, token_hash TEXT NOT NULL, token_prefix TEXT NOT NULL, token_last4 TEXT NOT NULL, scope TEXT NOT NULL DEFAULT 'global', agent_id TEXT, expires_at INTEGER, last_used_at INTEGER, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), UNIQUE(owner_type, owner_id, name))`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at) VALUES ('admin', 1, 'login', 'legacy-hash', 'adm_old00', '0000', 'global', ?)`, time.Now().Add(24*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := Open(ctx, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	var migratedName string
	if err := store.usersRead.QueryRowContext(ctx, `SELECT name FROM tokens WHERE token_hash = 'legacy-hash'`).Scan(&migratedName); err != nil {
		t.Fatal(err)
	}
	if !validLoginTokenName(migratedName) {
		t.Fatalf("migrated token name %q is invalid", migratedName)
	}
	for range 2 {
		if _, _, err := store.CreateAdminLoginToken(ctx, admin.ID, time.Now()); err != nil {
			t.Fatalf("create concurrent login token: %v", err)
		}
	}
	if _, err := store.CreateNamedAdminToken(ctx, admin.ID, "deploy", "read", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateNamedAdminToken(ctx, admin.ID, "deploy", "read", nil); err == nil {
		t.Fatal("duplicate named token succeeded")
	}
	if _, err := store.CreateNamedAdminToken(ctx, admin.ID, "login", "read", nil); err == nil {
		t.Fatal("user-created login token succeeded")
	}
	if _, err := store.CreateNamedAdminToken(ctx, admin.ID, "login-abcdef12", "read", nil); err == nil {
		t.Fatal("user-created login-prefixed token succeeded")
	}
	tokens, err := store.AdminTokens(ctx, admin.ID)
	if err != nil || len(tokens) != 4 {
		t.Fatalf("tokens = %+v, err = %v", tokens, err)
	}
	loginCount := 0
	loginNames := make(map[string]struct{})
	for _, token := range tokens {
		if token.Login {
			loginCount++
			if !validLoginTokenName(token.Name) || token.ExpiresAt == nil || time.Until(*token.ExpiresAt) > 24*time.Hour {
				t.Fatalf("login token metadata = %+v", token)
			}
			if _, exists := loginNames[token.Name]; exists {
				t.Fatalf("duplicate login token name %q", token.Name)
			}
			loginNames[token.Name] = struct{}{}
		}
	}
	if loginCount != 3 {
		t.Fatalf("listed %d login tokens, want 3", loginCount)
	}
}

func TestAdminLoginTokenFailureRollsBackLoginState(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "login-atomic", "atomic@example.test", "hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordLoginFailure(ctx, admin.Username); err != nil {
		t.Fatal(err)
	}
	if _, err := store.usersWrite.ExecContext(ctx, `CREATE TRIGGER reject_login_token BEFORE INSERT ON tokens WHEN NEW.name LIKE 'login-%' BEGIN SELECT RAISE(ABORT, 'test failure'); END`); err != nil {
		t.Fatal(err)
	}
	loginAt := time.Date(2026, time.December, 20, 12, 0, 0, 0, time.UTC)
	if _, _, err := store.CreateAdminLoginToken(ctx, admin.ID, loginAt); err == nil {
		t.Fatal("login token insert failure was ignored")
	}
	var lastLogin sql.NullInt64
	var failedAttempts int64
	if err := store.usersRead.QueryRowContext(ctx, `SELECT last_login, failed_attempts FROM admins WHERE id = ?`, admin.ID).Scan(&lastLogin, &failedAttempts); err != nil {
		t.Fatal(err)
	}
	if lastLogin.Valid || failedAttempts != 1 {
		t.Fatalf("login state after failed token insert = last_login %+v, failed_attempts %d", lastLogin, failedAttempts)
	}
	var failureRows int
	if err := store.usersRead.QueryRowContext(ctx, `SELECT COUNT(*) FROM account_login_failures WHERE admin_id = ?`, admin.ID).Scan(&failureRows); err != nil {
		t.Fatal(err)
	}
	if failureRows != 1 {
		t.Fatalf("login failure history rows = %d, want 1", failureRows)
	}
}

func validLoginTokenName(name string) bool {
	if len(name) != len("login-")+8 || !strings.HasPrefix(name, "login-") {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(name, "login-"))
	return err == nil
}

func TestOpenWithDatabaseDirPlacesBothSQLiteFilesAtOverride(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	databaseDir := filepath.Join(root, "database-files")
	store, err := OpenWithDatabaseDir(ctx, dataDir, databaseDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(databaseDir, "server.db"), filepath.Join(databaseDir, "users.db")} {
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
			t.Fatalf("database file %q: info=%v, err=%v", path, info, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dataDir, "db")); !os.IsNotExist(err) {
		t.Fatalf("default database directory unexpectedly exists: %v", err)
	}
}

func TestOpenRejectsEmptyDataDirectoryWithoutWritingToWorkingDirectory(t *testing.T) {
	if _, err := Open(context.Background(), ""); err == nil {
		t.Fatal("Open accepted an empty data directory")
	}
	if _, err := os.Stat("db"); !os.IsNotExist(err) {
		t.Fatalf("empty data directory created a working-directory db path: %v", err)
	}
}

func TestCheckDatabaseProbesAllDatabaseHandles(t *testing.T) {
	store, err := Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.CheckDatabase(context.Background()); err != nil {
		t.Fatalf("database probe failed: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := store.CheckDatabase(ctx); err == nil {
		t.Fatal("canceled database probe succeeded")
	}
	if err := store.usersWrite.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.CheckDatabase(context.Background()); err == nil {
		t.Fatal("database probe ignored an unavailable users database write handle")
	}
}

func TestDatabaseAdminAndSessionLifecycle(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	complete, err := store.SetupComplete(ctx)
	if err != nil || complete {
		t.Fatalf("initial setup state = %t, err=%v", complete, err)
	}
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "argon2-hash")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.AuthenticateAdmin(ctx, "steward"); err == nil {
		t.Fatal("disabled pending admin authenticated")
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	complete, err = store.SetupComplete(ctx)
	if err != nil || !complete {
		t.Fatalf("setup state after creating admin = %t, err=%v", complete, err)
	}
	if err := store.CreateSession(ctx, admin, "secret-session-value", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	got, err := store.AdminForSession(ctx, "secret-session-value")
	if err != nil || got.ID != admin.ID || got.Username != admin.Username {
		t.Fatalf("session admin = %+v, err=%v", got, err)
	}
	if _, err := store.AdminForSession(ctx, "wrong-session-value"); err == nil {
		t.Fatal("unknown session was accepted")
	}
	if err := store.TouchSession(ctx, "secret-session-value"); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteSession(ctx, "secret-session-value"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AdminForSession(ctx, "secret-session-value"); err == nil {
		t.Fatal("deleted session remained valid")
	}
}

func TestSetupRemainsCompleteWhenPrimaryAdminIsDisabled(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	primary, err := store.CreateAdmin(ctx, "primary-admin", "primary@example.test", "argon2-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, primary.ID); err != nil {
		t.Fatal(err)
	}
	invite, token, err := store.CreateAdminInvite(ctx, primary.ID, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if invite.ID == "" || token == "" {
		t.Fatal("admin invite was not created")
	}
	if err := store.AcceptAdminInvite(ctx, token, "secondary-admin", "secondary@example.test", "argon2-hash"); err != nil {
		t.Fatal(err)
	}
	var secondaryID int64
	if err := store.usersRead.QueryRowContext(ctx, `SELECT id FROM admins WHERE username = 'secondary-admin'`).Scan(&secondaryID); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := store.SetAdminEnabled(ctx, secondaryID, "primary-admin", false); err != nil {
		t.Fatal(err)
	}
	complete, err := store.SetupComplete(ctx)
	if err != nil || !complete {
		t.Fatalf("setup state after primary admin disable = %t, err=%v", complete, err)
	}
}

func TestAdminPasswordHashRequiresActiveAdmin(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "password-check", "password-check@example.test", "argon2-hash")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AdminPasswordHash(ctx, admin.ID); err == nil {
		t.Fatal("pending admin password hash was readable")
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	hash, err := store.AdminPasswordHash(ctx, admin.ID)
	if err != nil || hash != "argon2-hash" {
		t.Fatalf("active admin hash = %q, err = %v", hash, err)
	}
}

func TestAppSecretsExportAndRestoreReplacesRows(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if _, err := store.GetOrCreateSecret(ctx, "existing"); err != nil {
		t.Fatal(err)
	}
	if err := store.RestoreAppSecrets(ctx, map[string]string{"cookie_signing_key": "encoded", "installation_secret": "seed"}); err != nil {
		t.Fatal(err)
	}
	values, err := store.ExportAppSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(values) != 2 || values["cookie_signing_key"] != "encoded" || values["installation_secret"] != "seed" {
		t.Fatalf("restored app secrets = %#v", values)
	}
}

func TestSchedulerTablesUseCanonicalPersistentSchema(t *testing.T) {
	store, err := Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	for table, expected := range map[string][]string{
		"scheduler_tasks":   {"id", "name", "task_type", "enabled", "schedule", "last_run", "next_run", "last_status", "last_error", "run_count", "fail_count", "locked_by", "locked_at"},
		"scheduler_history": {"id", "task_id", "started_at", "finished_at", "status", "error", "duration_ms"},
	} {
		rows, err := store.serverRead.Query(`PRAGMA table_info(` + table + `)`)
		if err != nil {
			t.Fatalf("inspect %s schema: %v", table, err)
		}
		var columns []string
		for rows.Next() {
			var index, notNull, primaryKey int
			var name, dataType string
			var defaultValue any
			if err := rows.Scan(&index, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
				_ = rows.Close()
				t.Fatalf("read %s schema: %v", table, err)
			}
			columns = append(columns, name)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			t.Fatalf("iterate %s schema: %v", table, err)
		}
		if err := rows.Close(); err != nil {
			t.Fatalf("close %s schema rows: %v", table, err)
		}
		if len(columns) != len(expected) {
			t.Fatalf("%s columns = %v, want %v", table, columns, expected)
		}
		for index := range expected {
			if columns[index] != expected[index] {
				t.Errorf("%s column %d = %q, want %q", table, index, columns[index], expected[index])
			}
		}
	}
}

func TestSchemaIndexDetection(t *testing.T) {
	for _, statement := range []string{
		`CREATE INDEX IF NOT EXISTS idx_example ON example(value)`,
		`CREATE UNIQUE INDEX idx_example ON example(value)`,
	} {
		if !isSchemaIndex(statement) {
			t.Errorf("isSchemaIndex(%q) = false, want true", statement)
		}
	}
	for _, statement := range []string{
		`CREATE TABLE IF NOT EXISTS example (id INTEGER PRIMARY KEY)`,
		`ALTER TABLE example ADD COLUMN value TEXT`,
	} {
		if isSchemaIndex(statement) {
			t.Errorf("isSchemaIndex(%q) = true, want false", statement)
		}
	}
}

func TestRemoteUniqueIndexesMatchDatabaseNamespace(t *testing.T) {
	for _, test := range []struct {
		prefix string
		want   []string
	}{
		{prefix: "srv_", want: []string{"idx_ip_blocks_active_network"}},
		{prefix: "usr_", want: []string{"idx_tokens_owner_name", "idx_admins_email"}},
	} {
		indexes := remoteUniqueIndexes(test.prefix)
		if len(indexes) != len(test.want) {
			t.Fatalf("remoteUniqueIndexes(%q) returned %d indexes, want %d", test.prefix, len(indexes), len(test.want))
		}
		for index := range test.want {
			if indexes[index].name != test.want[index] || indexes[index].prefix != test.prefix {
				t.Errorf("remoteUniqueIndexes(%q)[%d] = %#v, want name %q and prefix %q", test.prefix, index, indexes[index], test.want[index], test.prefix)
			}
		}
	}
}

func TestAdminSessionConstraintMigrationCreatesVerifiedSnapshot(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	dbDir := filepath.Join(dataDir, "db")
	backupDir := filepath.Join(dataDir, "archives")
	if err := os.MkdirAll(dbDir, 0700); err != nil {
		t.Fatal(err)
	}
	legacy, err := sql.Open("sqlite", filepath.Join(dbDir, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacy.Exec(`CREATE TABLE admin_sessions (id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, admin_id INTEGER NOT NULL, source TEXT NOT NULL DEFAULT 'local', auth_method TEXT NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password', 'server_token', 'oidc', 'ldap', 'saml', '2fa')), ip_address TEXT NOT NULL, user_agent TEXT, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, last_active INTEGER NOT NULL)`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`INSERT INTO admin_sessions (id, token_hash, admin_id, auth_method, ip_address, created_at, expires_at, last_active) VALUES ('session-1', 'hash-1', 1, 'password', '192.0.2.1', 1, 2, 1)`); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := OpenWithDatabaseDirAndBackupDir(ctx, dataDir, dbDir, backupDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	entries, err := os.ReadDir(filepath.Join(backupDir, "premigration"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("pre-migration snapshot count = %d, want 1", len(entries))
	}
	name := entries[0].Name()
	if !strings.HasPrefix(name, "server.db.") || !strings.HasSuffix(name, ".db") || len(strings.TrimSuffix(strings.TrimPrefix(name, "server.db."), ".db")) != 16 {
		t.Fatalf("pre-migration snapshot name %q has an invalid timestamp", name)
	}
	info, err := entries[0].Info()
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("pre-migration snapshot mode = %04o, want 0600", info.Mode().Perm())
	}
	snapshot, err := sql.Open("sqlite", filepath.Join(backupDir, "premigration", name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = snapshot.Close() }()
	var rows int
	if err := snapshot.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_sessions`).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("snapshot admin_sessions row count = %d, %v", rows, err)
	}
	var integrity string
	if err := snapshot.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("snapshot integrity_check = %q, %v", integrity, err)
	}
}

func TestCreateAdminRejectsReservedSectionNames(t *testing.T) {
	store, err := Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	for _, username := range []string{"settings", "SECURITY", "users", "setup", "metrics"} {
		if _, err := store.CreateAdmin(context.Background(), username, "admin@example.net", "hash"); err == nil {
			t.Errorf("CreateAdmin(%q) succeeded; admin section names must be reserved", username)
		}
	}
}

func TestPrimaryAdminAndServerTokenSessionMethod(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	primary, err := store.PrimaryAdmin(ctx)
	if err != nil || primary.ID != admin.ID {
		t.Fatalf("primary admin = %+v, err = %v", primary, err)
	}
	if err := store.CreateSessionWithMethod(ctx, primary, "server-token-session", "127.0.0.1", "test", "server_token"); err != nil {
		t.Fatal(err)
	}
	var method string
	if err := store.serverRead.QueryRowContext(ctx, `SELECT auth_method FROM admin_sessions WHERE admin_id = ?`, admin.ID).Scan(&method); err != nil {
		t.Fatal(err)
	}
	if method != "server_token" {
		t.Fatalf("session auth method = %q", method)
	}
	if err := store.CreateSessionWithMethod(ctx, primary, "passkey-session", "127.0.0.1", "test", "passkey"); err != nil {
		t.Fatalf("create passkey session: %v", err)
	}
	if err := store.serverRead.QueryRowContext(ctx, `SELECT auth_method FROM admin_sessions WHERE auth_method = 'passkey'`).Scan(&method); err != nil {
		t.Fatal(err)
	}
	if method != "passkey" {
		t.Fatalf("passkey session auth method = %q", method)
	}
}

func TestVerifySQLiteForeignKeysReportsViolations(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	for _, statement := range []string{
		`PRAGMA foreign_keys = OFF`,
		`CREATE TABLE parent (id INTEGER PRIMARY KEY)`,
		`CREATE TABLE child (parent_id INTEGER REFERENCES parent(id))`,
		`INSERT INTO child (parent_id) VALUES (9)`,
	} {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("execute %q: %v", statement, err)
		}
	}
	if err := verifySQLiteForeignKeys(context.Background(), db); err == nil || !strings.Contains(err.Error(), "table child") {
		t.Fatalf("verifySQLiteForeignKeys() error = %v, want child-row violation", err)
	}
	if _, err := db.Exec(`DELETE FROM child`); err != nil {
		t.Fatal(err)
	}
	if err := verifySQLiteForeignKeys(context.Background(), db); err != nil {
		t.Fatalf("verifySQLiteForeignKeys() with valid rows: %v", err)
	}
}

func TestSQLiteMigrationFailureKeepsStoreForSelfHealingRetry(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	dbDir := filepath.Join(dataDir, "db")
	if err := os.MkdirAll(dbDir, 0700); err != nil {
		t.Fatal(err)
	}
	legacy, err := sql.Open("sqlite", filepath.Join(dbDir, "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`CREATE TABLE admins (id INTEGER PRIMARY KEY, username TEXT NOT NULL, password TEXT NOT NULL, email TEXT)`,
		`INSERT INTO admins (id, username, password) VALUES (1, 'duplicate', 'hash-1'), (2, 'duplicate', 'hash-2')`,
	} {
		if _, err := legacy.Exec(statement); err != nil {
			t.Fatalf("execute legacy setup %q: %v", statement, err)
		}
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := OpenWithDatabaseDirAndBackupDir(ctx, dataDir, dbDir, filepath.Join(dataDir, "backups"))
	if !errors.Is(err, ErrDatabaseUnavailable) || store == nil {
		t.Fatalf("OpenWithDatabaseDirAndBackupDir() = (%v, %v), want retained store and unavailable error", store, err)
	}
	defer func() { _ = store.Close() }()
	if _, err := store.usersWrite.ExecContext(ctx, `DELETE FROM admins WHERE id = 2`); err != nil {
		t.Fatalf("repair duplicate legacy row: %v", err)
	}
	if err := store.CheckDatabase(ctx); err != nil {
		t.Fatalf("CheckDatabase() did not complete the retry: %v", err)
	}
	var indexes int
	if err := store.usersRead.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_admins_username'`).Scan(&indexes); err != nil {
		t.Fatal(err)
	}
	if indexes != 1 {
		t.Fatalf("username index count = %d, want 1 after migration retry", indexes)
	}
}

func TestAdminTokenAndActivationState(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "hash")
	if err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != 36 || token[:4] != "adm_" {
		t.Fatalf("token = %q, expected adm_ plus 32 characters", token)
	}
	var tokenHash string
	if err := store.usersRead.QueryRowContext(ctx, `SELECT token_hash FROM tokens WHERE owner_type = 'admin' AND owner_id = ?`, admin.ID).Scan(&tokenHash); err != nil {
		t.Fatal(err)
	}
	if tokenHash == token {
		t.Fatal("raw API token was stored")
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	validatedAdmin, err := store.AdminForToken(ctx, token)
	if err != nil || validatedAdmin.ID != admin.ID || validatedAdmin.Username != admin.Username {
		t.Fatalf("AdminForToken = %+v, err = %v", validatedAdmin, err)
	}
	if _, err := store.AdminForToken(ctx, "adm_invalid"); err != ErrAdminTokenInvalid {
		t.Fatalf("invalid AdminForToken error = %v", err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err == nil {
		t.Fatal("already active admin was activated again")
	}
	if err := store.UpdateLastLogin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.AuthenticateAdmin(ctx, "steward"); err != nil {
		t.Fatalf("active admin lookup failed: %v", err)
	}
	if err := store.Ping(ctx); err != nil {
		t.Fatal(err)
	}

	expires := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	namedToken, err := store.CreateNamedAdminToken(ctx, admin.ID, "deploy", "read-write", &expires)
	if err != nil {
		t.Fatal(err)
	}
	namedAdmin, err := store.AdminForToken(ctx, namedToken)
	if err != nil || namedAdmin.ID != admin.ID || namedAdmin.TokenScope != "read-write" {
		t.Fatalf("named AdminForToken = %+v, err = %v", namedAdmin, err)
	}
	tokens, err := store.AdminTokens(ctx, admin.ID)
	if err != nil || len(tokens) != 2 {
		t.Fatalf("AdminTokens = %+v, err = %v", tokens, err)
	}
	if tokens[0].Name != "deploy" || tokens[0].Scope != "read-write" || tokens[0].TokenPrefix != namedToken[:8] || tokens[0].TokenLast4 != namedToken[len(namedToken)-4:] || tokens[0].ExpiresAt == nil || !tokens[0].ExpiresAt.Equal(expires) {
		t.Fatalf("named token metadata = %+v", tokens[0])
	}
	if _, err := store.usersRead.ExecContext(ctx, `UPDATE tokens SET expires_at = ? WHERE token_prefix = ?`, time.Now().UTC().Unix()-1, namedToken[:8]); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AdminForToken(ctx, namedToken); err != ErrAdminTokenInvalid {
		t.Fatalf("expired AdminForToken error = %v", err)
	}
	revoked, err := store.RevokeAdminToken(ctx, admin.ID, tokens[0].ID)
	if err != nil || !revoked {
		t.Fatalf("RevokeAdminToken = %t, err = %v", revoked, err)
	}
	if _, err := store.AdminForToken(ctx, namedToken); err != ErrAdminTokenInvalid {
		t.Fatalf("revoked AdminForToken error = %v", err)
	}
}

func TestAdminProfileTokenLifecycle(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	first, metadata, created, err := store.CreateOrRotateAdminProfileToken(ctx, admin.ID, 7*24*time.Hour, 365*24*time.Hour)
	if err != nil || !created || metadata.Name != "profile" || metadata.Scope != "global" || metadata.ExpiresAt == nil {
		t.Fatalf("create profile token: created=%t metadata=%+v err=%v", created, metadata, err)
	}
	if _, err := store.AdminForToken(ctx, first); err != nil {
		t.Fatalf("created profile token rejected: %v", err)
	}
	second, rotated, created, err := store.CreateOrRotateAdminProfileToken(ctx, admin.ID, 0, 365*24*time.Hour)
	if err != nil || created || rotated.ID != metadata.ID || rotated.Scope != metadata.Scope || rotated.ExpiresAt == nil || !rotated.ExpiresAt.Equal(*metadata.ExpiresAt) {
		t.Fatalf("rotate profile token: created=%t metadata=%+v err=%v", created, rotated, err)
	}
	if _, err := store.AdminForToken(ctx, first); err != ErrAdminTokenInvalid {
		t.Fatalf("previous profile token error = %v", err)
	}
	if _, err := store.AdminForToken(ctx, second); err != nil {
		t.Fatalf("rotated profile token rejected: %v", err)
	}
	loginToken, _, err := store.CreateAdminLoginToken(ctx, admin.ID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if adopted, err := store.AdoptAdminProfileToken(ctx, admin.ID, loginToken); err != nil || adopted {
		t.Fatalf("login token adoption = %t, err=%v; want false", adopted, err)
	}
	existing, err := store.CreateNamedAdminToken(ctx, admin.ID, "deploy", "read", nil)
	if err != nil {
		t.Fatal(err)
	}
	adopted, err := store.AdoptAdminProfileToken(ctx, admin.ID, existing)
	if err != nil || !adopted {
		t.Fatalf("adopt existing token = %t, err=%v", adopted, err)
	}
	if _, err := store.AdminForToken(ctx, second); err != ErrAdminTokenInvalid {
		t.Fatalf("replaced profile token error = %v", err)
	}
	adopted, err = store.AdoptAdminProfileToken(ctx, admin.ID, existing)
	if err != nil || !adopted {
		t.Fatalf("adopt current profile token = %t, err=%v", adopted, err)
	}
	tokens, err := store.AdminTokens(ctx, admin.ID)
	if err != nil || len(tokens) != 2 {
		t.Fatalf("adopted profile metadata = %+v, err=%v", tokens, err)
	}
	profileFound, loginFound := false, false
	for _, token := range tokens {
		profileFound = profileFound || token.Name == "profile" && token.Scope == "read"
		loginFound = loginFound || strings.HasPrefix(token.Name, "login-") && token.Login
	}
	if !profileFound || !loginFound {
		t.Fatalf("profile or login token missing after adoption: %+v", tokens)
	}
}

func TestAdminLoginLockoutResetsAfterSuccessfulAuthentication(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= 5; attempt++ {
		locked, err := store.RecordLoginFailure(ctx, "steward")
		if err != nil {
			t.Fatal(err)
		}
		if got := locked; got != (attempt == 5) {
			t.Fatalf("attempt %d locked = %t", attempt, got)
		}
	}
	locked, err := store.AdminLoginLocked(ctx, admin.ID)
	if err != nil || !locked {
		t.Fatalf("admin locked = %t, err=%v", locked, err)
	}
	if err := store.UpdateLastLogin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	locked, err = store.AdminLoginLocked(ctx, admin.ID)
	if err != nil || locked {
		t.Fatalf("lockout after successful login reset = %t, err=%v", locked, err)
	}
}

func TestAccountLockoutEscalatesAndResetsWithConfiguredWindows(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "lockout-test", "lockout@example.net", "argon2-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	settings := AccountLockoutSettings{
		SoftAttempts: 2, SoftWindow: 15 * time.Minute, SoftDuration: 15 * time.Minute,
		HardAttempts: 3, HardWindow: time.Hour, HardDuration: time.Hour,
		PermanentAttempts: 4, PermanentWindow: 24 * time.Hour,
	}
	now := time.Date(2026, time.December, 14, 12, 0, 0, 0, time.UTC)
	wantEvents := []string{"", "security.account_soft_locked", "security.account_hard_locked", "security.account_locked"}
	for attempt, wantEvent := range wantEvents {
		result, err := store.RecordLoginFailureWithSettings(ctx, admin.Username, now.Add(time.Duration(attempt)*time.Second), settings)
		if err != nil {
			t.Fatal(err)
		}
		wantLocked := attempt > 0
		if result.Event != wantEvent || result.Locked != wantLocked {
			t.Fatalf("attempt %d result = %+v, want event %q and locked=%t", attempt+1, result, wantEvent, wantLocked)
		}
	}
	if err := store.UpdateLastLogin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	locked, err := store.AdminLoginLocked(ctx, admin.ID)
	if err != nil || locked {
		t.Fatalf("lockout after successful login reset = %t, err=%v", locked, err)
	}
	var count int
	if err := store.usersRead.QueryRowContext(ctx, `SELECT COUNT(*) FROM account_login_failures WHERE admin_id = ?`, admin.ID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("failure history rows after successful login = %d, err=%v", count, err)
	}
}

func TestSetupTokenStoredHashedAndRevocable(t *testing.T) {
	store, err := Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	path := filepath.Join(t.TempDir(), "setup_token.txt")
	token, err := store.EnsureSetupToken(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != 32 || !store.SetupTokenValid(path, token) {
		t.Fatal("generated setup token did not validate")
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(stored) == token || len(stored) != 65 {
		t.Fatal("setup token was not stored as a SHA-256 hash")
	}
	existing, err := store.EnsureSetupToken(path)
	if err != nil || existing != "" {
		t.Fatalf("existing token result = %q, err=%v", existing, err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if store.SetupTokenValid(path, token) {
		t.Fatal("setup token in a permissive file was accepted")
	}
	if _, err := store.EnsureSetupToken(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("existing setup token mode = %v, err=%v; want 0600", info, err)
	}
	if err := store.RevokeSetupToken(path); err != nil {
		t.Fatal(err)
	}
	if store.SetupTokenValid(path, token) {
		t.Fatal("revoked setup token remained valid")
	}
}

func TestPrivateDatabaseFileModes(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	for _, name := range []string{"server.db", "users.db"} {
		info, err := os.Stat(filepath.Join(dir, "db", name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Errorf("%s mode = %04o, want 0600", name, info.Mode().Perm())
		}
	}
}

func TestGetOrCreateSecretPersistsRandomBytes(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	first, err := store.GetOrCreateSecret(ctx, "csrf_token_secret")
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.GetOrCreateSecret(ctx, "csrf_token_secret")
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 32 || !bytes.Equal(first, second) {
		t.Fatalf("persisted secret length = %d, values match = %t", len(first), bytes.Equal(first, second))
	}
	if _, err := store.GetOrCreateSecret(ctx, ""); err == nil {
		t.Fatal("empty secret name was accepted")
	}
	var count int
	if err := store.serverRead.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name = ?`, "csrf_token_secret").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("secret rows = %d, want 1", count)
	}
}

func TestGetOrCreateSecretsInitializesRequiredRowsAtomically(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	names := []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"}
	first, err := store.GetOrCreateSecrets(ctx, names)
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.GetOrCreateSecrets(ctx, names)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != len(names) || len(second) != len(names) {
		t.Fatalf("secret batch sizes = %d and %d, want %d", len(first), len(second), len(names))
	}
	for _, name := range names {
		if len(first[name]) != 32 || !bytes.Equal(first[name], second[name]) {
			t.Errorf("%s was not persisted as a stable 32-byte secret", name)
		}
	}
	var count int
	if err := store.serverRead.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != len(names) {
		t.Fatalf("application secret rows = %d, want %d", count, len(names))
	}
	if _, err := store.GetOrCreateSecrets(ctx, []string{"valid", ""}); err == nil {
		t.Fatal("batch with an empty secret name was accepted")
	}
}

func TestAppSecretsMigrationPreservesLegacySecretAndAddsVersion(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	dbDir := filepath.Join(dataDir, "db")
	if err := os.MkdirAll(dbDir, 0700); err != nil {
		t.Fatal(err)
	}
	legacy, err := sql.Open("sqlite", filepath.Join(dbDir, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	const legacyValue = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	if _, err := legacy.Exec(`CREATE TABLE app_secrets (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')))`); err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`INSERT INTO app_secrets (key, value, updated_at) VALUES (?, ?, ?)`, "csrf_token_secret", legacyValue, 1700000000); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := Open(ctx, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	var name, value, updatedAt string
	var version int
	if err := store.serverRead.QueryRowContext(ctx, `SELECT name, value, version, updated_at FROM app_secrets WHERE name = ?`, "csrf_token_secret").Scan(&name, &value, &version, &updatedAt); err != nil {
		t.Fatal(err)
	}
	if name != "csrf_token_secret" || value != legacyValue || version != 1 || updatedAt != "2023-11-14T22:13:20Z" {
		t.Fatalf("migrated app secret = (%q, %q, %d, %q)", name, value, version, updatedAt)
	}
}
