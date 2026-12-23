package storage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

var ErrSetupTokenInvalid = errors.New("setup token is invalid or already used")
var ErrAdminTokenInvalid = errors.New("administrator token is invalid")
var ErrDatabaseDegraded = errors.New("remote database unavailable; using local SQLite mirror")
var ErrDatabaseUnavailable = errors.New("database is unavailable")
var ErrMirrorJournalPending = errors.New("local mirror journal must be replayed before remote recovery")

type databaseHandles struct {
	serverRead  *sql.DB
	serverWrite *sql.DB
	usersRead   *sql.DB
	usersWrite  *sql.DB
}

type Store struct {
	serverRead         *sql.DB
	serverWrite        *sql.DB
	usersRead          *sql.DB
	usersWrite         *sql.DB
	remote             bool
	driver             string
	mirror             *localMirror
	routeMu            sync.RWMutex
	checkMu            sync.Mutex
	active             databaseHandles
	connect            func(context.Context) (databaseHandles, error)
	cachePath          string
	cacheOptions       DatabaseOptions
	backupDir          string
	primaryUnavailable bool
	migrationPending   bool
	seedServerPath     string
	seedUsersPath      string
}

type unavailableDatabaseDriver struct{}

func (unavailableDatabaseDriver) Open(string) (driver.Conn, error) {
	return nil, ErrDatabaseUnavailable
}

var registerUnavailableDatabase sync.Once

func (s *Store) dbHandles() databaseHandles {
	if s == nil {
		return databaseHandles{}
	}
	s.routeMu.RLock()
	handles := s.active
	s.routeMu.RUnlock()
	if handles.serverRead != nil || handles.serverWrite != nil || handles.usersRead != nil || handles.usersWrite != nil {
		return handles
	}
	return databaseHandles{serverRead: s.serverRead, serverWrite: s.serverWrite, usersRead: s.usersRead, usersWrite: s.usersWrite}
}

func (s *Store) setActiveHandles(handles databaseHandles) {
	s.routeMu.Lock()
	s.active = handles
	s.routeMu.Unlock()
}

type Admin struct {
	ID         int64
	Username   string
	Email      string
	Role       string
	TokenScope string
}

type AccountLockoutSettings struct {
	SoftAttempts      int
	SoftWindow        time.Duration
	SoftDuration      time.Duration
	HardAttempts      int
	HardWindow        time.Duration
	HardDuration      time.Duration
	PermanentAttempts int
	PermanentWindow   time.Duration
}

type AccountLockoutResult struct {
	Locked      bool
	LockedUntil time.Time
	Event       string
	Attempts    int
	Duration    time.Duration
}

type AdminToken struct {
	ID          int64
	Name        string
	Scope       string
	TokenPrefix string
	TokenLast4  string
	ExpiresAt   *time.Time
	LastUsedAt  *time.Time
	CreatedAt   time.Time
	Login       bool
}

type AdminPreferences struct {
	Theme        string `json:"theme"`
	FontSize     string `json:"font_size"`
	ReduceMotion bool   `json:"reduce_motion"`
	DateFormat   string `json:"date_format"`
	TimeFormat   string `json:"time_format"`
}

var reservedAdminUsernames = map[string]struct{}{
	"admins": {}, "agents": {}, "announcements": {}, "backup": {}, "branding": {},
	"breaches": {}, "cluster": {}, "compliance": {}, "database": {}, "domains": {},
	"email": {}, "footer": {}, "info": {}, "logs": {}, "maintenance": {},
	"metrics": {}, "moderation": {}, "network": {}, "nodes": {}, "notifications": {},
	"notify": {}, "orgs": {}, "pages": {}, "privacy": {}, "reports": {}, "restart": {},
	"roles": {}, "scheduler": {}, "security": {}, "seo": {}, "settings": {},
	"setup": {}, "ssl": {}, "stats": {}, "status": {}, "tracking": {},
	"update": {}, "updates": {}, "url": {}, "users": {}, "web": {},
}

func ReservedAdminUsername(value string) bool {
	_, reserved := reservedAdminUsernames[strings.ToLower(strings.TrimSpace(value))]
	return reserved
}

func Open(ctx context.Context, dataDir string) (*Store, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("database data directory is required")
	}
	return OpenWithDatabaseDir(ctx, dataDir, filepath.Join(dataDir, "db"))
}

func OpenWithDatabaseDir(ctx context.Context, dataDir, dbDir string) (*Store, error) {
	return OpenWithDatabaseDirAndBackupDir(ctx, dataDir, dbDir, filepath.Join(dataDir, "backups"))
}

func OpenWithDatabaseDirAndBackupDir(ctx context.Context, dataDir, dbDir, backupDir string) (*Store, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("database data directory is required")
	}
	if strings.TrimSpace(dbDir) == "" {
		dbDir = filepath.Join(dataDir, "db")
	}
	if err := os.MkdirAll(dbDir, 0700); err != nil {
		return nil, fmt.Errorf("create database directory: %w", err)
	}
	if err := os.Chmod(dbDir, 0700); err != nil {
		return nil, fmt.Errorf("secure database directory: %w", err)
	}
	serverRead, serverWrite, err := openPair(filepath.Join(dbDir, "server.db"))
	if err != nil {
		return nil, fmt.Errorf("open server database: %w", err)
	}
	usersRead, usersWrite, err := openPair(filepath.Join(dbDir, "users.db"))
	if err != nil {
		_ = serverRead.Close()
		_ = serverWrite.Close()
		return nil, fmt.Errorf("open users database: %w", err)
	}
	if strings.TrimSpace(backupDir) == "" {
		backupDir = filepath.Join(dataDir, "backups")
	}
	store := &Store{serverRead: serverRead, serverWrite: serverWrite, usersRead: usersRead, usersWrite: usersWrite, driver: "sqlite", backupDir: backupDir, active: databaseHandles{serverRead: serverRead, serverWrite: serverWrite, usersRead: usersRead, usersWrite: usersWrite}}
	if err := store.migrate(ctx); err != nil {
		store.migrationPending = true
		return store, fmt.Errorf("%w: migrate SQLite databases: %v", ErrDatabaseUnavailable, err)
	}
	return store, nil
}

func OpenWithOptions(ctx context.Context, dataDir, dbDir string, options DatabaseOptions) (*Store, error) {
	driverName := normalizeStorageDriver(options.Driver)
	if driverName == "" && (options.URL != "" || options.Host != "") {
		return nil, errors.New("database connection settings require an explicit supported driver")
	}
	if driverName == "" || driverName == "sqlite" {
		if options.URL != "" {
			path := options.URL
			if parsed, err := url.Parse(options.URL); err == nil && strings.EqualFold(parsed.Scheme, "file") {
				path = parsed.Path
			} else if err != nil || parsed.Scheme != "" {
				return nil, errors.New("SQLite database URL must be an absolute path or file URL")
			}
			if !filepath.IsAbs(path) {
				return nil, errors.New("SQLite database path must be absolute")
			}
			dbDir = filepath.Dir(path)
		}
		return OpenWithDatabaseDirAndBackupDir(ctx, dataDir, dbDir, options.BackupDir)
	}
	if dbDir == "" {
		dbDir = filepath.Join(dataDir, "db")
	}
	cachePath := options.CachePath
	if cachePath == "" {
		cachePath = filepath.Join(dbDir, "cache.db")
	}
	connect := func(connectContext context.Context) (databaseHandles, error) {
		serverRead, serverWrite, err := openRemotePair(connectContext, driverName, options, "srv_")
		if err != nil {
			return databaseHandles{}, err
		}
		usersRead, usersWrite, err := openRemotePair(connectContext, driverName, options, "usr_")
		if err != nil {
			_ = serverRead.Close()
			_ = serverWrite.Close()
			return databaseHandles{}, err
		}
		return databaseHandles{serverRead: serverRead, serverWrite: serverWrite, usersRead: usersRead, usersWrite: usersWrite}, nil
	}
	remoteHandles, err := connect(ctx)
	if err != nil {
		if store, fallbackErr := openStoreFromLocalMirror(ctx, dbDir, cachePath, options, driverName, connect); fallbackErr == nil {
			return store, nil
		}
		store := unavailableRemoteStore(dbDir, cachePath, options, driverName, connect)
		return store, fmt.Errorf("%w: open %s database: %v", ErrDatabaseUnavailable, driverName, err)
	}
	store := &Store{serverRead: remoteHandles.serverRead, serverWrite: remoteHandles.serverWrite, usersRead: remoteHandles.usersRead, usersWrite: remoteHandles.usersWrite, remote: true, driver: driverName, backupDir: options.BackupDir, active: remoteHandles, connect: connect, cachePath: cachePath, cacheOptions: options, seedServerPath: filepath.Join(dbDir, "server.db"), seedUsersPath: filepath.Join(dbDir, "users.db")}
	if err := store.migrate(ctx); err != nil {
		_ = store.Close()
		if fallback, fallbackErr := openStoreFromLocalMirror(ctx, dbDir, cachePath, options, driverName, connect); fallbackErr == nil {
			return fallback, nil
		}
		unavailable := unavailableRemoteStore(dbDir, cachePath, options, driverName, connect)
		return unavailable, fmt.Errorf("%w: migrate %s database: %v", ErrDatabaseUnavailable, driverName, err)
	}
	serverPath := filepath.Join(dbDir, "server.db")
	usersPath := filepath.Join(dbDir, "users.db")
	if isRegularFile(serverPath) && isRegularFile(usersPath) {
		if err := store.SeedRemoteFromSQLite(ctx, serverPath, usersPath); err != nil {
			_ = store.Close()
			if fallback, fallbackErr := openStoreFromLocalMirror(ctx, dbDir, cachePath, options, driverName, connect); fallbackErr == nil {
				return fallback, nil
			}
			unavailable := unavailableRemoteStore(dbDir, cachePath, options, driverName, connect)
			return unavailable, fmt.Errorf("%w: migrate local SQLite data to %s: %v", ErrDatabaseUnavailable, driverName, err)
		}
	}
	if err := store.openLocalMirror(ctx, cachePath, options); err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("initialize local SQLite mirror: %w", err)
	}
	return store, nil
}

func unavailableRemoteStore(dbDir, cachePath string, options DatabaseOptions, driverName string, connect func(context.Context) (databaseHandles, error)) *Store {
	registerUnavailableDatabase.Do(func() {
		sql.Register("casanon-unavailable", unavailableDatabaseDriver{})
	})
	db, _ := sql.Open("casanon-unavailable", "")
	handles := databaseHandles{serverRead: db, serverWrite: db, usersRead: db, usersWrite: db}
	return &Store{
		serverRead: db, serverWrite: db, usersRead: db, usersWrite: db,
		remote: true, driver: driverName, connect: connect, cachePath: cachePath,
		cacheOptions: options, primaryUnavailable: true, active: handles,
		seedServerPath: filepath.Join(dbDir, "server.db"), seedUsersPath: filepath.Join(dbDir, "users.db"),
	}
}

func openStoreFromLocalMirror(ctx context.Context, dbDir, cachePath string, options DatabaseOptions, driverName string, connect func(context.Context) (databaseHandles, error)) (*Store, error) {
	if !isRegularFile(cachePath) {
		return nil, errors.New("local mirror file is unavailable")
	}
	store := unavailableRemoteStore(dbDir, cachePath, options, driverName, connect)
	if err := store.openLocalMirror(ctx, cachePath, options); err != nil {
		_ = store.Close()
		return nil, err
	}
	if !store.IsDegraded() || !store.LocalMirrorStatus(ctx).Ready {
		_ = store.Close()
		return nil, errors.New("local mirror has no completed snapshot")
	}
	return store, nil
}

func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func TestConnection(ctx context.Context, options DatabaseOptions) error {
	driverName := normalizeStorageDriver(options.Driver)
	if driverName == "" || driverName == "sqlite" || driverName == "unsupported" {
		return errors.New("connection tests require a supported remote database driver")
	}
	readDB, writeDB, err := openRemotePair(ctx, driverName, options, "srv_")
	if err != nil {
		return err
	}
	return errors.Join(readDB.Close(), writeDB.Close())
}

func normalizeStorageDriver(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "":
		return ""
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
		return "unsupported"
	}
}

func openRemotePair(ctx context.Context, driverName string, options DatabaseOptions, prefix string) (*sql.DB, *sql.DB, error) {
	var readDB, writeDB *sql.DB
	var err error
	switch driverName {
	case "postgres":
		var dsn string
		dsn, err = options.postgresDSN()
		if err == nil {
			readDB, writeDB, err = openPostgresPair(dsn, prefix)
		}
	case "mysql":
		readDB, writeDB, err = openMySQLPair(options, prefix)
	case "mssql":
		readDB, writeDB, err = openMSSQLPair(options, prefix)
	case "libsql":
		readDB, writeDB, err = openLibSQLPair(options, prefix)
	default:
		err = fmt.Errorf("database driver %q is not supported by this runtime", driverName)
	}
	if err != nil {
		return nil, nil, err
	}
	probeContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var probe int
	if err := readDB.QueryRowContext(probeContext, `SELECT 1`).Scan(&probe); err != nil {
		_ = readDB.Close()
		_ = writeDB.Close()
		return nil, nil, err
	}
	if probe != 1 {
		_ = readDB.Close()
		_ = writeDB.Close()
		return nil, nil, errors.New("database connectivity probe returned an unexpected result")
	}
	return readDB, writeDB, nil
}

func openPair(path string) (*sql.DB, *sql.DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, nil, err
	}
	if file, err := os.OpenFile(path, os.O_CREATE, 0600); err != nil {
		return nil, nil, err
	} else if err := file.Close(); err != nil {
		return nil, nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		return nil, nil, err
	}
	writeDSN := sqliteDSN(path, false)
	readDSN := sqliteDSN(path, true)
	writeDB, err := sql.Open("sqlite", writeDSN)
	if err != nil {
		return nil, nil, err
	}
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)
	readDB, err := sql.Open("sqlite", readDSN)
	if err != nil {
		_ = writeDB.Close()
		return nil, nil, err
	}
	readDB.SetMaxOpenConns(4)
	readDB.SetMaxIdleConns(4)
	return readDB, writeDB, nil
}

func sqliteDSN(path string, readOnly bool) string {
	mode := "rwc"
	if readOnly {
		mode = "rw"
	}
	fileURL := (&url.URL{Scheme: "file", Path: path}).String()
	return fileURL + "?mode=" + mode + "&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)"
}

func (s *Store) migrate(ctx context.Context) error {
	serverSchema := []string{
		`CREATE TABLE IF NOT EXISTS security_allowlist (cidr TEXT PRIMARY KEY, description TEXT NOT NULL, added_at INTEGER NOT NULL, added_by TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS app_secret_revocations (name TEXT NOT NULL, version INTEGER NOT NULL, node_id TEXT NOT NULL, revoked_at TEXT NOT NULL, PRIMARY KEY (name, version, node_id))`,
		`CREATE TABLE IF NOT EXISTS captcha_challenges (id TEXT PRIMARY KEY, answer_hash TEXT NOT NULL, expires_at INTEGER NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS idx_captcha_challenges_expires ON captcha_challenges(expires_at)`,
		`CREATE TABLE IF NOT EXISTS security_reports (tracking_id TEXT PRIMARY KEY, id_window INTEGER NOT NULL, severity TEXT NOT NULL, component TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'received', body_enc BLOB NOT NULL, body_alg TEXT NOT NULL, contact_enc BLOB, researcher_language TEXT NOT NULL DEFAULT 'en', credit_pref TEXT NOT NULL DEFAULT 'no', credit_name TEXT, researcher_comment TEXT NOT NULL DEFAULT '', disclosure_date TEXT, cve_requested INTEGER NOT NULL DEFAULT 0, cve_id TEXT, token_hash TEXT NOT NULL, token_last_used TEXT, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), closed_at INTEGER)`,
		`CREATE INDEX IF NOT EXISTS idx_security_reports_status ON security_reports(status, created_at)`,
		`CREATE TABLE IF NOT EXISTS security_thanks (tracking_id TEXT PRIMARY KEY, credit TEXT NOT NULL, visible INTEGER NOT NULL DEFAULT 1, severity TEXT NOT NULL, disclosed_on TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS admin_sessions (id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, admin_id INTEGER NOT NULL, source TEXT NOT NULL DEFAULT 'local', auth_method TEXT NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password', 'server_token', 'oidc', 'ldap', 'saml', '2fa', 'passkey')), ip_address TEXT NOT NULL, user_agent TEXT, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), expires_at INTEGER NOT NULL, last_active INTEGER NOT NULL DEFAULT (strftime('%s', 'now')))`,
		`CREATE TABLE IF NOT EXISTS admin_login_fingerprints (admin_id INTEGER NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('ip', 'device')), fingerprint TEXT NOT NULL, first_seen INTEGER NOT NULL, PRIMARY KEY (admin_id, kind, fingerprint))`,
		`CREATE INDEX IF NOT EXISTS idx_admin_sessions_admin ON admin_sessions(admin_id)`,
		`CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions(expires_at)`,
		`CREATE TABLE IF NOT EXISTS rate_limits (key TEXT PRIMARY KEY, count INTEGER NOT NULL DEFAULT 1, prev_count INTEGER NOT NULL DEFAULT 0, window_start INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')))`,
		`CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start)`,
		`CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), level TEXT NOT NULL DEFAULT 'info', category TEXT NOT NULL, action TEXT NOT NULL, actor_type TEXT, actor_id TEXT, actor_ip TEXT, target_type TEXT, target_id TEXT, details TEXT, success INTEGER NOT NULL DEFAULT 1)`,
		`CREATE TABLE IF NOT EXISTS learned_origins (host TEXT PRIMARY KEY, scheme TEXT CHECK (scheme IS NULL OR scheme IN ('http', 'https')), first_seen INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), observed_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), source TEXT NOT NULL DEFAULT 'trusted_proxy')`,
		`CREATE INDEX IF NOT EXISTS idx_learned_origins_observed ON learned_origins(observed_at)`,
		`CREATE TABLE IF NOT EXISTS scheduler_tasks (id TEXT PRIMARY KEY, name TEXT NOT NULL, task_type TEXT NOT NULL DEFAULT 'global' CHECK (task_type IN ('global', 'local')), enabled INTEGER NOT NULL DEFAULT 1, schedule TEXT NOT NULL, last_run INTEGER, next_run INTEGER, last_status TEXT CHECK (last_status IS NULL OR last_status IN ('success', 'failed', 'running', 'skipped', 'interrupted')), last_error TEXT, run_count INTEGER NOT NULL DEFAULT 0, fail_count INTEGER NOT NULL DEFAULT 0, locked_by TEXT, locked_at INTEGER)`,
		`CREATE TABLE IF NOT EXISTS scheduler_history (id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL, started_at INTEGER NOT NULL, finished_at INTEGER, status TEXT NOT NULL CHECK (status IN ('running', 'success', 'failed')), error TEXT, duration_ms INTEGER)`,
		`CREATE INDEX IF NOT EXISTS idx_scheduler_history_task ON scheduler_history(task_id)`,
		`CREATE INDEX IF NOT EXISTS idx_scheduler_history_started ON scheduler_history(started_at)`,
		`CREATE TABLE IF NOT EXISTS update_check_state (id TEXT PRIMARY KEY CHECK (id = 'server'), channel TEXT NOT NULL, current_version TEXT NOT NULL, latest_version TEXT NOT NULL, available INTEGER NOT NULL, checked_at INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS update_dismissals (admin_id INTEGER PRIMARY KEY, version TEXT NOT NULL, dismissed_at INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS security_key_metadata (id INTEGER PRIMARY KEY CHECK (id = 1), fingerprint TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, last_rotated_at INTEGER, keyservers_published TEXT NOT NULL DEFAULT '[]', revoked INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS sensitive_action_attempts (id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id TEXT NOT NULL, action TEXT NOT NULL, attempted_at INTEGER NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS idx_sensitive_action_attempts_actor_time ON sensitive_action_attempts(actor_id, attempted_at)`,
		`CREATE TABLE IF NOT EXISTS ip_blocks (id INTEGER PRIMARY KEY AUTOINCREMENT, network TEXT NOT NULL, ip TEXT NOT NULL, cidr TEXT, type TEXT NOT NULL CHECK(type IN ('temporary', 'extended', 'permanent')), reason TEXT NOT NULL, blocked_at INTEGER NOT NULL, expires_at INTEGER, offense_count INTEGER NOT NULL DEFAULT 1, auto_blocked INTEGER NOT NULL DEFAULT 0, blocked_by TEXT, released_at INTEGER)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_ip_blocks_active_network ON ip_blocks(network) WHERE released_at IS NULL`,
		`CREATE INDEX IF NOT EXISTS idx_ip_blocks_history ON ip_blocks(blocked_at, released_at, expires_at)`,
	}
	usersSchema := []string{
		`CREATE TABLE IF NOT EXISTS password_history (id INTEGER PRIMARY KEY AUTOINCREMENT, account_kind TEXT NOT NULL CHECK (account_kind IN ('admin', 'user')), account_id INTEGER NOT NULL, hash TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')))`,
		`CREATE INDEX IF NOT EXISTS idx_password_history_owner ON password_history(account_kind, account_id, created_at DESC)`,
		`CREATE TABLE IF NOT EXISTS password_resets (id INTEGER PRIMARY KEY AUTOINCREMENT, token_hash TEXT NOT NULL UNIQUE, user_type TEXT NOT NULL, user_id INTEGER NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER)`,
		`CREATE INDEX IF NOT EXISTS idx_password_resets_owner ON password_resets(user_type, user_id, expires_at)`,
		`CREATE TABLE IF NOT EXISTS account_login_failures (id INTEGER PRIMARY KEY AUTOINCREMENT, admin_id INTEGER NOT NULL, failed_at INTEGER NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS idx_account_login_failures_admin_time ON account_login_failures(admin_id, failed_at)`,
		`CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, password TEXT NOT NULL, password_changed_at INTEGER, must_change_password INTEGER NOT NULL DEFAULT 0, email TEXT, email_verified INTEGER NOT NULL DEFAULT 0, notification_email TEXT, notification_email_verified INTEGER NOT NULL DEFAULT 0, role TEXT NOT NULL DEFAULT 'admin', enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), last_login INTEGER, failed_attempts INTEGER NOT NULL DEFAULT 0, failed_window_start INTEGER NOT NULL DEFAULT 0, locked_until INTEGER, source TEXT NOT NULL DEFAULT 'local', external_id TEXT, groups TEXT, last_sync INTEGER, mfa_reminder_dismissed_at INTEGER)`,
		`CREATE TABLE IF NOT EXISTS totp_secrets (id INTEGER PRIMARY KEY AUTOINCREMENT, user_type TEXT NOT NULL, user_id INTEGER NOT NULL, secret TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending_setup' CHECK (state IN ('pending_setup', 'pending_ack', 'active')), pending_expires_at INTEGER, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), last_used INTEGER)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_totp_user ON totp_secrets(user_type, user_id)`,
		`CREATE TABLE IF NOT EXISTS partial_sessions (token_hash TEXT PRIMARY KEY, user_type TEXT NOT NULL, user_id INTEGER NOT NULL, auth_method TEXT NOT NULL DEFAULT 'password', source TEXT NOT NULL DEFAULT 'local', idp_sid TEXT, idp_sub TEXT, idp_refresh_token TEXT, expires_at INTEGER NOT NULL, used_at INTEGER)`,
		`CREATE INDEX IF NOT EXISTS idx_partial_sessions_expires ON partial_sessions(expires_at)`,
		`CREATE TABLE IF NOT EXISTS recovery_keys (id INTEGER PRIMARY KEY AUTOINCREMENT, user_type TEXT NOT NULL, user_id INTEGER NOT NULL, set_id TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE, state TEXT NOT NULL DEFAULT 'pending_ack' CHECK (state IN ('pending_ack', 'active')), used_at INTEGER, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')))`,
		`CREATE INDEX IF NOT EXISTS idx_recovery_keys_user ON recovery_keys(user_type, user_id, set_id)`,
		`CREATE TABLE IF NOT EXISTS recovery_acknowledgements (id_hash TEXT PRIMARY KEY, user_type TEXT NOT NULL, user_id INTEGER NOT NULL, credential_kind TEXT NOT NULL CHECK (credential_kind IN ('totp', 'passkey')), credential_id TEXT NOT NULL, set_id TEXT NOT NULL, set_digest TEXT NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER)`,
		`CREATE TABLE IF NOT EXISTS passkeys (id TEXT PRIMARY KEY, credential_id TEXT NOT NULL UNIQUE, user_type TEXT NOT NULL, user_id INTEGER NOT NULL, name TEXT NOT NULL, public_key TEXT NOT NULL, sign_count INTEGER NOT NULL DEFAULT 0, transports TEXT, aaguid TEXT, rp_id TEXT NOT NULL, credential_json TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('pending_ack', 'active')), pending_expires_at INTEGER, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), last_used INTEGER)`,
		`CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_type, user_id)`,
		`CREATE TABLE IF NOT EXISTS webauthn_users (user_type TEXT NOT NULL, user_id INTEGER NOT NULL, rp_id TEXT NOT NULL, user_handle TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), PRIMARY KEY (user_type, user_id, rp_id))`,
		`CREATE TABLE IF NOT EXISTS webauthn_challenges (id TEXT PRIMARY KEY, purpose TEXT NOT NULL CHECK (purpose IN ('register', 'login', 'reauth')), user_type TEXT, user_id INTEGER, binding TEXT, challenge TEXT NOT NULL, rp_id TEXT NOT NULL, origin TEXT NOT NULL, session_data TEXT NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER)`,
		`CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires ON webauthn_challenges(expires_at)`,
		`CREATE TABLE IF NOT EXISTS invites (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, code_hash TEXT NOT NULL UNIQUE, username TEXT, role TEXT NOT NULL, max_uses INTEGER NOT NULL, use_count INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'active', revoked_at INTEGER, expires_at INTEGER, created_by INTEGER NOT NULL, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')))`,
		`CREATE INDEX IF NOT EXISTS idx_invites_owner ON invites(created_by, kind, created_at)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_username ON admins(username)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_email ON admins(lower(email)) WHERE email IS NOT NULL`,
		`CREATE TABLE IF NOT EXISTS admin_preferences (id INTEGER PRIMARY KEY AUTOINCREMENT, admin_id INTEGER NOT NULL UNIQUE, theme TEXT NOT NULL DEFAULT 'dark', font_size TEXT NOT NULL DEFAULT 'medium', reduce_motion INTEGER NOT NULL DEFAULT 0, date_format TEXT NOT NULL DEFAULT 'auto', time_format TEXT NOT NULL DEFAULT 'auto', notifications TEXT NOT NULL DEFAULT '{}', created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')))`,
		`CREATE TABLE IF NOT EXISTS tokens (id INTEGER PRIMARY KEY AUTOINCREMENT, owner_type TEXT NOT NULL, owner_id INTEGER NOT NULL, name TEXT NOT NULL, token_hash TEXT NOT NULL, token_prefix TEXT NOT NULL, token_last4 TEXT NOT NULL, scope TEXT NOT NULL DEFAULT 'global', agent_id TEXT, expires_at INTEGER, last_used_at INTEGER, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')))`,
		`CREATE INDEX IF NOT EXISTS idx_tokens_hash ON tokens(token_hash)`,
		`CREATE INDEX IF NOT EXISTS idx_tokens_owner ON tokens(owner_type, owner_id)`,
		`CREATE TABLE IF NOT EXISTS admin_notifications (id TEXT PRIMARY KEY, admin_id INTEGER NOT NULL, type TEXT NOT NULL, title TEXT NOT NULL, message TEXT NOT NULL, link TEXT NOT NULL DEFAULT '', read INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS idx_admin_notifications_owner_created ON admin_notifications(admin_id, created_at DESC)`,
	}
	serverSchema = append(serverSchema, `CREATE TABLE IF NOT EXISTS oidc_logout_replays (provider TEXT NOT NULL, jti_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY (provider, jti_hash))`)
	serverIndexes := make([]string, 0)
	serverTables := make([]string, 0, len(serverSchema))
	for _, statement := range serverSchema {
		if isSchemaIndex(statement) {
			serverIndexes = append(serverIndexes, statement)
			continue
		}
		serverTables = append(serverTables, statement)
	}
	userIndexes := make([]string, 0)
	userTables := make([]string, 0, len(usersSchema))
	for _, statement := range usersSchema {
		if isSchemaIndex(statement) {
			userIndexes = append(userIndexes, statement)
			continue
		}
		userTables = append(userTables, statement)
	}
	serverIndexes = append(serverIndexes, `CREATE UNIQUE INDEX IF NOT EXISTS idx_app_secrets_name ON app_secrets(name)`)
	userIndexes = append(userIndexes, `CREATE UNIQUE INDEX IF NOT EXISTS idx_tokens_owner_name ON tokens(owner_type, owner_id, name)`)
	for _, statement := range serverTables {
		if _, err := s.serverWrite.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	for _, statement := range userTables {
		if _, err := s.usersWrite.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	if s.remote {
		for _, group := range []struct {
			db         *sql.DB
			statements []string
			prefix     string
		}{{s.serverWrite, serverTables, "srv_"}, {s.usersWrite, userTables, "usr_"}} {
			for _, statement := range group.statements {
				if err := ensureRemoteTableColumns(ctx, s.driver, group.db, statement, group.prefix); err != nil {
					return err
				}
			}
		}
	}
	if s.remote {
		if err := ensureRemoteAppSecretsSchema(ctx, s.driver, s.serverWrite); err != nil {
			return err
		}
		if s.driver == "libsql" {
			if err := ensureLibSQLAdminSessionAuthMethods(ctx, s.serverWrite); err != nil {
				return err
			}
		}
		if err := ensureLoginTokenNames(ctx, s.usersWrite); err != nil {
			return err
		}
		if err := ensureRemoteUniqueIndexes(ctx, s.driver, s.serverWrite, "srv_"); err != nil {
			return err
		}
		if err := ensureRemoteUniqueIndexes(ctx, s.driver, s.usersWrite, "usr_"); err != nil {
			return err
		}
		if err := executeSchemaIndexes(ctx, s.serverWrite, s.usersWrite, s.driver, s.remote, serverIndexes, userIndexes); err != nil {
			return err
		}
		return nil
	}
	if err := ensureAppSecretsSchema(ctx, s.serverWrite); err != nil {
		return err
	}
	if err := ensureAdminLoginWindowColumn(ctx, s.usersWrite); err != nil {
		return err
	}
	if err := ensureLoginTokenNames(ctx, s.usersWrite); err != nil {
		return err
	}
	if err := ensureAdminSessionAuthMethods(ctx, s.serverWrite, s.backupDir); err != nil {
		return err
	}
	if err := ensureAdminSessionOIDCClaims(ctx, s.serverWrite); err != nil {
		return err
	}
	if err := ensurePartialSessionOIDCClaims(ctx, s.usersWrite); err != nil {
		return err
	}
	if err := ensureSecurityResearcherLanguage(ctx, s.serverWrite); err != nil {
		return err
	}
	return executeSchemaIndexes(ctx, s.serverWrite, s.usersWrite, s.driver, s.remote, serverIndexes, userIndexes)
}

func isSchemaIndex(statement string) bool {
	upper := strings.ToUpper(strings.TrimSpace(statement))
	return strings.HasPrefix(upper, "CREATE INDEX ") || strings.HasPrefix(upper, "CREATE UNIQUE INDEX ")
}

func executeSchemaIndexes(ctx context.Context, serverDB, usersDB *sql.DB, driver string, remote bool, serverIndexes, usersIndexes []string) error {
	for _, group := range []struct {
		db         *sql.DB
		statements []string
		prefix     string
	}{{serverDB, serverIndexes, "srv_"}, {usersDB, usersIndexes, "usr_"}} {
		for _, statement := range group.statements {
			if driver == "mysql" && strings.Contains(statement, "idx_ip_blocks_active_network") {
				continue
			}
			if remote && strings.Contains(statement, "idx_admins_email") {
				continue
			}
			if _, err := group.db.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("create schema index %s: %w", group.prefix, err)
			}
		}
	}
	return nil
}

func ensureLibSQLAdminSessionAuthMethods(ctx context.Context, db *sql.DB) error {
	const table = "srv_admin_sessions"
	var schema string
	if err := db.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&schema); err != nil {
		return fmt.Errorf("inspect libSQL admin_sessions schema: %w", err)
	}
	if strings.Contains(schema, "'oidc'") && strings.Contains(schema, "'saml'") && strings.Contains(schema, "'passkey'") {
		return nil
	}
	var sourceRows int64
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_sessions`).Scan(&sourceRows); err != nil {
		return fmt.Errorf("count libSQL admin_sessions rows: %w", err)
	}
	stamp := time.Now().UTC()
	var snapshotName string
	for {
		snapshotName = table + "_premigration_" + stamp.Format("20060102T150405Z")
		var count int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, snapshotName).Scan(&count); err != nil {
			return fmt.Errorf("check libSQL pre-migration snapshot name: %w", err)
		}
		if count == 0 {
			break
		}
		stamp = stamp.Add(time.Second)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE `+snapshotName+` AS SELECT * FROM admin_sessions`); err != nil {
		return fmt.Errorf("create libSQL admin_sessions snapshot: %w", err)
	}
	var snapshotRows int64
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+snapshotName).Scan(&snapshotRows); err != nil {
		return fmt.Errorf("count libSQL admin_sessions snapshot rows: %w", err)
	}
	if snapshotRows != sourceRows {
		return fmt.Errorf("libSQL admin_sessions snapshot row count %d differs from source row count %d", snapshotRows, sourceRows)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin libSQL admin_sessions rebuild: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `ALTER TABLE admin_sessions RENAME TO srv_admin_sessions_legacy_auth`); err != nil {
		return fmt.Errorf("rename legacy libSQL admin_sessions: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE admin_sessions (id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, admin_id INTEGER NOT NULL, source TEXT NOT NULL DEFAULT 'local', auth_method TEXT NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password', 'server_token', 'oidc', 'ldap', 'saml', '2fa', 'passkey')), ip_address TEXT NOT NULL, user_agent TEXT, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), expires_at INTEGER NOT NULL, last_active INTEGER NOT NULL DEFAULT (strftime('%s', 'now')))`); err != nil {
		return fmt.Errorf("create canonical libSQL admin_sessions: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO admin_sessions (id, token_hash, admin_id, source, auth_method, ip_address, user_agent, created_at, expires_at, last_active) SELECT id, token_hash, admin_id, source, auth_method, ip_address, user_agent, created_at, expires_at, last_active FROM srv_admin_sessions_legacy_auth`); err != nil {
		return fmt.Errorf("copy libSQL admin_sessions rows: %w", err)
	}
	var rebuiltRows int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_sessions`).Scan(&rebuiltRows); err != nil {
		return fmt.Errorf("count rebuilt libSQL admin_sessions rows: %w", err)
	}
	if rebuiltRows != sourceRows {
		return fmt.Errorf("rebuilt libSQL admin_sessions row count %d differs from source row count %d", rebuiltRows, sourceRows)
	}
	if err := verifySQLiteForeignKeys(ctx, tx); err != nil {
		return fmt.Errorf("verify rebuilt libSQL admin_sessions foreign keys: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE srv_admin_sessions_legacy_auth`); err != nil {
		return fmt.Errorf("drop replaced libSQL admin_sessions: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit libSQL admin_sessions rebuild: %w", err)
	}
	return nil
}

func libSQLPremigrationTableTimestamp(name string) (time.Time, bool) {
	const marker = "_premigration_"
	position := strings.LastIndex(name, marker)
	if position <= 0 {
		return time.Time{}, false
	}
	suffix := name[position+len(marker):]
	if len(suffix) != 16 {
		return time.Time{}, false
	}
	createdAt, err := time.Parse("20060102T150405Z", suffix)
	return createdAt, err == nil && createdAt.Format("20060102T150405Z") == suffix
}

type schemaQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func verifySQLiteForeignKeys(ctx context.Context, queryer schemaQueryer) error {
	rows, err := queryer.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	if rows.Next() {
		var table, parent string
		var rowID sql.NullInt64
		var foreignKey int
		if err := rows.Scan(&table, &rowID, &parent, &foreignKey); err != nil {
			return err
		}
		return fmt.Errorf("table %s row %v violates foreign key %d referencing %s", table, rowID, foreignKey, parent)
	}
	return rows.Err()
}

func (s *Store) CleanupLibSQLPremigrationSnapshots(ctx context.Context, cutoff time.Time) error {
	if s == nil || !s.remote || s.driver != "libsql" {
		return nil
	}
	rows, err := s.serverWrite.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		return fmt.Errorf("list libSQL pre-migration snapshots: %w", err)
	}
	var expired []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return err
		}
		if createdAt, ok := libSQLPremigrationTableTimestamp(name); ok && createdAt.Before(cutoff) {
			expired = append(expired, name)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, name := range expired {
		quotedName := strings.ReplaceAll(name, `"`, `""`)
		if _, err := s.serverWrite.ExecContext(ctx, `DROP TABLE "`+quotedName+`"`); err != nil {
			return fmt.Errorf("drop expired libSQL pre-migration snapshot %q: %w", name, err)
		}
	}
	return nil
}

type remoteUniqueIndex struct {
	name      string
	prefix    string
	statement string
}

func remoteUniqueIndexes(prefix string) []remoteUniqueIndex {
	indexes := []remoteUniqueIndex{
		{"idx_tokens_owner_name", "usr_", `CREATE UNIQUE INDEX IF NOT EXISTS idx_tokens_owner_name ON tokens(owner_type, owner_id, name)`},
		{"idx_admins_email", "usr_", `CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_email ON admins(email_normalized)`},
		{"idx_ip_blocks_active_network", "srv_", `CREATE UNIQUE INDEX IF NOT EXISTS idx_ip_blocks_active_network ON ip_blocks(network) WHERE released_at IS NULL`},
	}
	filtered := make([]remoteUniqueIndex, 0, len(indexes))
	for _, index := range indexes {
		if index.prefix == prefix {
			filtered = append(filtered, index)
		}
	}
	return filtered
}

func ensureRemoteUniqueIndexes(ctx context.Context, driverName string, db *sql.DB, prefix string) error {
	if driverName == "mysql" {
		columns := []struct{ table, name, definition, prefix string }{
			{"usr_admins", "email_normalized", `VARCHAR(255) GENERATED ALWAYS AS (LOWER(email)) STORED`, "usr_"},
			{"srv_ip_blocks", "active_network", `VARCHAR(255) GENERATED ALWAYS AS (CASE WHEN released_at IS NULL THEN network ELSE NULL END) STORED`, "srv_"},
		}
		for _, column := range columns {
			if column.prefix != prefix {
				continue
			}
			columns, err := mysqlTableColumnNames(ctx, db, column.table)
			if err != nil {
				return fmt.Errorf("inspect MySQL %s: %w", column.table, err)
			}
			if !columns[column.name] {
				if _, err := db.ExecContext(ctx, "ALTER TABLE "+column.table+" ADD COLUMN "+column.name+" "+column.definition); err != nil {
					return fmt.Errorf("add MySQL %s.%s: %w", column.table, column.name, err)
				}
			}
		}
	}
	if driverName == "mssql" {
		for _, column := range []struct{ table, name, definition, prefix string }{
			{"usr_admins", "email_normalized", `AS (LOWER([email])) PERSISTED`, "usr_"},
		} {
			if column.prefix != prefix {
				continue
			}
			columns, err := mssqlTableColumnNames(ctx, db, column.table)
			if err != nil {
				return fmt.Errorf("inspect SQL Server %s: %w", column.table, err)
			}
			if !columns[column.name] {
				statement := "ALTER TABLE dbo.[" + column.table + "] ADD [" + column.name + "] " + column.definition
				if _, err := db.ExecContext(ctx, statement); err != nil {
					return fmt.Errorf("add SQL Server %s.%s: %w", column.table, column.name, err)
				}
			}
		}
	}
	for _, index := range remoteUniqueIndexes(prefix) {
		exists, err := remoteIndexExists(ctx, driverName, db, index.prefix+index.name)
		if err != nil {
			return fmt.Errorf("inspect %s index %s: %w", driverName, index.name, err)
		}
		if exists {
			continue
		}
		statement := index.statement
		if driverName == "postgres" || driverName == "libsql" {
			if index.name == "idx_admins_email" {
				statement = `CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_email ON admins(lower(email)) WHERE email IS NOT NULL`
			}
		} else if driverName == "mysql" && index.name == "idx_ip_blocks_active_network" {
			statement = `CREATE UNIQUE INDEX IF NOT EXISTS idx_ip_blocks_active_network ON ip_blocks(active_network)`
		}
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("create %s index %s: %w", driverName, index.name, err)
		}
	}
	return nil
}

func remoteIndexExists(ctx context.Context, driverName string, db *sql.DB, name string) (bool, error) {
	var query string
	switch driverName {
	case "postgres":
		query = `SELECT COUNT(*) FROM pg_catalog.pg_indexes WHERE schemaname = current_schema() AND indexname = ?`
	case "mysql":
		query = `SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND index_name = ?`
	case "mssql":
		query = `SELECT COUNT(*) FROM sys.indexes WHERE name = ?`
	case "libsql":
		query = `SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?`
	default:
		return false, fmt.Errorf("unsupported remote database migration driver %q", driverName)
	}
	var count int
	if err := db.QueryRowContext(ctx, query, name).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

func ensureRemoteAppSecretsSchema(ctx context.Context, driverName string, db *sql.DB) error {
	columns, err := remoteTableColumns(ctx, driverName, db, "srv_app_secrets")
	if err != nil {
		return fmt.Errorf("inspect remote application secrets: %w", err)
	}
	if !columns["name"] {
		if _, err := db.ExecContext(ctx, `ALTER TABLE srv_app_secrets ADD COLUMN name TEXT`); err != nil {
			return fmt.Errorf("add remote application secret name: %w", err)
		}
	}
	if !columns["version"] {
		if _, err := db.ExecContext(ctx, `ALTER TABLE srv_app_secrets ADD COLUMN version INTEGER NOT NULL DEFAULT 1`); err != nil {
			return fmt.Errorf("add remote application secret version: %w", err)
		}
	}
	if columns["key"] {
		legacyKey := `"key"`
		switch driverName {
		case "mysql":
			legacyKey = "`key`"
		case "mssql":
			legacyKey = "[key]"
		}
		if _, err := db.ExecContext(ctx, `UPDATE srv_app_secrets SET name = `+legacyKey+` WHERE name IS NULL OR name = ''`); err != nil {
			return fmt.Errorf("copy legacy remote application secret names: %w", err)
		}
	}
	var normalizeTimestamps string
	switch driverName {
	case "postgres":
		normalizeTimestamps = `UPDATE srv_app_secrets SET updated_at = to_timestamp(updated_at::double precision)::text WHERE updated_at ~ '^[0-9]+$'`
	case "mysql":
		normalizeTimestamps = `UPDATE srv_app_secrets SET updated_at = FROM_UNIXTIME(updated_at) WHERE updated_at REGEXP '^[0-9]+$'`
	case "mssql":
		normalizeTimestamps = `UPDATE srv_app_secrets SET updated_at = CONVERT(varchar(30), DATEADD(SECOND, TRY_CONVERT(bigint, updated_at), CONVERT(datetime2, '19700101')), 127) WHERE TRY_CONVERT(bigint, updated_at) IS NOT NULL`
	case "libsql":
		normalizeTimestamps = `UPDATE srv_app_secrets SET updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', updated_at, 'unixepoch') WHERE typeof(updated_at) = 'integer'`
	}
	if _, err := db.ExecContext(ctx, normalizeTimestamps); err != nil {
		return fmt.Errorf("normalize remote application secret timestamps: %w", err)
	}
	return nil
}

func remoteTableColumns(ctx context.Context, driverName string, db *sql.DB, table string) (map[string]bool, error) {
	switch driverName {
	case "postgres":
		return postgresTableColumnNames(ctx, db, table)
	case "mysql":
		return mysqlTableColumnNames(ctx, db, table)
	case "mssql":
		return mssqlTableColumnNames(ctx, db, table)
	case "libsql":
		return libSQLTableColumnNames(ctx, db, table)
	default:
		return nil, fmt.Errorf("unsupported remote database migration driver %q", driverName)
	}
}

func ensureRemoteTableColumns(ctx context.Context, driverName string, db *sql.DB, statement, prefix string) error {
	match := postgresCreateTable.FindStringSubmatch(statement)
	if len(match) != 2 {
		return nil
	}
	table := prefix + match[1]
	open := strings.Index(statement, "(")
	close := matchingSQLParen(statement, open)
	if open < 0 || close < 0 {
		return fmt.Errorf("parse %s migration table %s", driverName, table)
	}
	columns, err := remoteTableColumns(ctx, driverName, db, table)
	if err != nil {
		return fmt.Errorf("inspect %s table %s: %w", driverName, table, err)
	}
	for _, definition := range splitSQLDefinitions(statement[open+1 : close]) {
		column := postgresFirstIdentifier.FindStringSubmatch(definition)
		if len(column) != 3 || strings.EqualFold(column[1], "PRIMARY") || strings.EqualFold(column[1], "UNIQUE") || strings.EqualFold(column[1], "CHECK") || strings.EqualFold(column[1], "CONSTRAINT") || strings.EqualFold(column[1], "FOREIGN") {
			continue
		}
		name := strings.ToLower(column[1])
		if columns[name] || name == "id" && strings.Contains(strings.ToUpper(column[2]), "PRIMARY KEY") {
			continue
		}
		switch driverName {
		case "postgres":
			definition = strings.ReplaceAll(definition, "INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY")
			definition = strings.ReplaceAll(definition, "BLOB", "BYTEA")
			definition = strings.ReplaceAll(definition, "strftime('%s', 'now')", "EXTRACT(EPOCH FROM NOW())::BIGINT")
			_, err = db.ExecContext(ctx, "ALTER TABLE "+table+" ADD COLUMN IF NOT EXISTS "+definition)
		case "mysql":
			definition = strings.ReplaceAll(definition, "INTEGER PRIMARY KEY AUTOINCREMENT", "BIGINT PRIMARY KEY AUTO_INCREMENT")
			definition = strings.ReplaceAll(definition, "BLOB", "LONGBLOB")
			err = mysqlAddColumn(ctx, db, table, definition)
		case "mssql":
			err = mssqlAddColumn(ctx, db, table, definition)
		case "libsql":
			_, err = db.ExecContext(ctx, "ALTER TABLE "+table+" ADD COLUMN "+definition)
		}
		if err != nil {
			return fmt.Errorf("add %s column %s.%s: %w", driverName, table, column[1], err)
		}
	}
	return nil
}

func libSQLTableColumnNames(ctx context.Context, db *sql.DB, table string) (map[string]bool, error) {
	if !mysqlIdentifier.MatchString(table) {
		return nil, errors.New("libSQL table name is invalid")
	}
	rows, err := db.QueryContext(ctx, `SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	columns := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		columns[strings.ToLower(name)] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return columns, nil
}

func ensureAppSecretsSchema(ctx context.Context, db *sql.DB) error {
	columns, err := sqliteTableColumns(ctx, db, "app_secrets")
	if err != nil {
		return fmt.Errorf("inspect app_secrets schema: %w", err)
	}
	legacyKey := columns["key"]
	if !columns["name"] {
		if _, err := db.ExecContext(ctx, `ALTER TABLE app_secrets ADD COLUMN name TEXT`); err != nil {
			return fmt.Errorf("add app_secrets name column: %w", err)
		}
	}
	if !columns["version"] {
		if _, err := db.ExecContext(ctx, `ALTER TABLE app_secrets ADD COLUMN version INTEGER NOT NULL DEFAULT 1`); err != nil {
			return fmt.Errorf("add app_secrets version column: %w", err)
		}
	}
	if legacyKey {
		if _, err := db.ExecContext(ctx, `UPDATE app_secrets SET name = key WHERE name IS NULL OR name = ''`); err != nil {
			return fmt.Errorf("copy legacy app_secrets names: %w", err)
		}
	}
	if _, err := db.ExecContext(ctx, `UPDATE app_secrets SET updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', updated_at, 'unixepoch') WHERE typeof(updated_at) = 'integer'`); err != nil {
		return fmt.Errorf("normalize app_secrets timestamps: %w", err)
	}
	return nil
}

func sqliteTableColumns(ctx context.Context, db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return nil, fmt.Errorf("read %s columns: %w", table, err)
	}
	defer func() { _ = rows.Close() }()
	columns := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, dataType string
		var notNull, primaryKey int
		var defaultValue any
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			return nil, fmt.Errorf("scan %s column: %w", table, err)
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate %s columns: %w", table, err)
	}
	return columns, nil
}

func ensureLoginTokenNames(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, `SELECT id, owner_type, owner_id FROM tokens WHERE name = 'login'`)
	if err != nil {
		return fmt.Errorf("read legacy login tokens: %w", err)
	}
	type legacyLoginToken struct {
		id      int64
		owner   string
		ownerID any
	}
	var tokens []legacyLoginToken
	for rows.Next() {
		var token legacyLoginToken
		if err := rows.Scan(&token.id, &token.owner, &token.ownerID); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan legacy login token: %w", err)
		}
		tokens = append(tokens, token)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate legacy login tokens: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close legacy login token rows: %w", err)
	}
	for _, token := range tokens {
		renamed := false
		for attempt := 0; attempt < 8; attempt++ {
			var suffix [4]byte
			if _, err := rand.Read(suffix[:]); err != nil {
				return fmt.Errorf("generate migrated login token name: %w", err)
			}
			name := "login-" + hex.EncodeToString(suffix[:])
			var existing int
			err := db.QueryRowContext(ctx, `SELECT 1 FROM tokens WHERE owner_type = ? AND owner_id = ? AND name = ? AND id <> ?`, token.owner, token.ownerID, name, token.id).Scan(&existing)
			if err == nil {
				continue
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("check migrated login token name: %w", err)
			}
			result, err := db.ExecContext(ctx, `UPDATE tokens SET name = ? WHERE id = ? AND name = 'login'`, name, token.id)
			if err != nil {
				return fmt.Errorf("rename legacy login token: %w", err)
			}
			if _, err := result.RowsAffected(); err != nil {
				return fmt.Errorf("confirm legacy login token rename: %w", err)
			}
			renamed = true
			break
		}
		if !renamed {
			return errors.New("could not generate a unique migrated login token name")
		}
	}
	return nil
}

func ensureAdminSessionOIDCClaims(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(admin_sessions)`)
	if err != nil {
		return err
	}
	columns := map[string]bool{}
	for rows.Next() {
		var index, notNull, primaryKey int
		var name, dataType string
		var defaultValue any
		if err := rows.Scan(&index, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, column := range []struct{ name, kind string }{{"idp_sid", "TEXT"}, {"idp_sub", "TEXT"}, {"idp_refresh_token", "TEXT"}, {"idp_refresh_at", "INTEGER"}, {"idp_refresh_lock_until", "INTEGER"}} {
		if !columns[column.name] {
			if _, err := db.ExecContext(ctx, `ALTER TABLE admin_sessions ADD COLUMN `+column.name+` `+column.kind); err != nil {
				return err
			}
		}
	}
	return nil
}

func ensurePartialSessionOIDCClaims(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(partial_sessions)`)
	if err != nil {
		return err
	}
	columns := map[string]bool{}
	for rows.Next() {
		var index, notNull, primaryKey int
		var name, dataType string
		var defaultValue any
		if err := rows.Scan(&index, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, column := range []string{"idp_sid", "idp_sub", "idp_refresh_token"} {
		if !columns[column] {
			if _, err := db.ExecContext(ctx, `ALTER TABLE partial_sessions ADD COLUMN `+column+` TEXT`); err != nil {
				return err
			}
		}
	}
	return nil
}

func ensureAdminSessionAuthMethods(ctx context.Context, db *sql.DB, backupDir string) error {
	var schema string
	if err := db.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'admin_sessions'`).Scan(&schema); err != nil {
		return err
	}
	columns := map[string]bool{}
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(admin_sessions)`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var index, notNull, primaryKey int
		var name, dataType string
		var defaultValue any
		if err := rows.Scan(&index, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !columns["source"] {
		if _, err := db.ExecContext(ctx, `ALTER TABLE admin_sessions ADD COLUMN source TEXT NOT NULL DEFAULT 'local'`); err != nil {
			return err
		}
	}
	if !columns["auth_method"] {
		if _, err := db.ExecContext(ctx, `ALTER TABLE admin_sessions ADD COLUMN auth_method TEXT NOT NULL DEFAULT 'password'`); err != nil {
			return err
		}
	}
	if strings.Contains(schema, "'oidc'") && strings.Contains(schema, "'saml'") && strings.Contains(schema, "'passkey'") {
		return nil
	}
	var sourceRows int64
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_sessions`).Scan(&sourceRows); err != nil {
		return fmt.Errorf("count admin_sessions before migration: %w", err)
	}
	if _, err := createPremigrationSnapshot(ctx, db, "admin_sessions", backupDir); err != nil {
		return fmt.Errorf("create admin_sessions pre-migration snapshot: %w", err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `ALTER TABLE admin_sessions RENAME TO admin_sessions_legacy_auth`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE admin_sessions (id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, admin_id INTEGER NOT NULL, source TEXT NOT NULL DEFAULT 'local', auth_method TEXT NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password', 'server_token', 'oidc', 'ldap', 'saml', '2fa', 'passkey')), ip_address TEXT NOT NULL, user_agent TEXT, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), expires_at INTEGER NOT NULL, last_active INTEGER NOT NULL DEFAULT (strftime('%s', 'now')))`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO admin_sessions (id, token_hash, admin_id, source, auth_method, ip_address, user_agent, created_at, expires_at, last_active) SELECT id, token_hash, admin_id, source, auth_method, ip_address, user_agent, created_at, expires_at, last_active FROM admin_sessions_legacy_auth`); err != nil {
		return err
	}
	var rebuiltRows int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_sessions`).Scan(&rebuiltRows); err != nil {
		return fmt.Errorf("count rebuilt admin_sessions rows: %w", err)
	}
	if rebuiltRows != sourceRows {
		return fmt.Errorf("rebuilt admin_sessions row count %d differs from source row count %d", rebuiltRows, sourceRows)
	}
	if err := verifySQLiteForeignKeys(ctx, tx); err != nil {
		return fmt.Errorf("verify rebuilt admin_sessions foreign keys: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE admin_sessions_legacy_auth`); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}

func createPremigrationSnapshot(ctx context.Context, db *sql.DB, table, backupDir string) (string, error) {
	var source string
	rows, err := db.QueryContext(ctx, `PRAGMA database_list`)
	if err != nil {
		return "", err
	}
	for rows.Next() {
		var sequence int
		var name, path string
		if err := rows.Scan(&sequence, &name, &path); err != nil {
			_ = rows.Close()
			return "", err
		}
		if name == "main" {
			source = path
			break
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return "", err
	}
	if err := rows.Close(); err != nil {
		return "", err
	}
	if source == "" {
		return "", errors.New("SQLite main database path is unavailable")
	}
	if strings.TrimSpace(backupDir) == "" {
		backupDir = filepath.Join(filepath.Dir(source), "..", "backups")
	}
	if err := os.MkdirAll(filepath.Join(backupDir, "premigration"), 0700); err != nil {
		return "", err
	}
	premigrationDir := filepath.Join(backupDir, "premigration")
	if err := os.Chmod(backupDir, 0700); err != nil {
		return "", err
	}
	if err := os.Chmod(premigrationDir, 0700); err != nil {
		return "", err
	}
	var sourceRows int64
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&sourceRows); err != nil {
		return "", err
	}
	stamp := time.Now().UTC()
	var target string
	for {
		target = filepath.Join(premigrationDir, filepath.Base(source)+"."+stamp.Format("20060102T150405Z")+".db")
		if _, err := os.Lstat(target); errors.Is(err, os.ErrNotExist) {
			break
		} else if err != nil {
			return "", err
		}
		stamp = stamp.Add(time.Second)
	}
	quotedTarget := strings.ReplaceAll(target, "'", "''")
	if _, err := db.ExecContext(ctx, `VACUUM INTO '`+quotedTarget+`'`); err != nil {
		return "", err
	}
	if err := os.Chmod(target, 0600); err != nil {
		return "", err
	}
	snapshot, err := sql.Open("sqlite", sqliteDSN(target, true))
	if err != nil {
		return "", err
	}
	defer func() { _ = snapshot.Close() }()
	var integrity string
	if err := snapshot.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integrity); err != nil {
		return "", err
	}
	if integrity != "ok" {
		return "", fmt.Errorf("integrity_check returned %q", integrity)
	}
	var snapshotRows int64
	if err := snapshot.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&snapshotRows); err != nil {
		return "", err
	}
	if snapshotRows != sourceRows {
		return "", fmt.Errorf("snapshot row count %d differs from source row count %d", snapshotRows, sourceRows)
	}
	return target, nil
}

func ensureSecurityResearcherLanguage(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(security_reports)`)
	if err != nil {
		return err
	}
	found := false
	for rows.Next() {
		var index int
		var name, dataType string
		var notNull, primaryKey int
		var defaultValue any
		if err := rows.Scan(&index, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		if name == "researcher_language" {
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if found {
		return nil
	}
	_, err = db.ExecContext(ctx, `ALTER TABLE security_reports ADD COLUMN researcher_language TEXT NOT NULL DEFAULT 'en'`)
	return err
}

func ensureAdminLoginWindowColumn(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(admins)`)
	if err != nil {
		return err
	}
	found := false
	for rows.Next() {
		var index int
		var name, dataType string
		var notNull, primaryKey int
		var defaultValue any
		if err := rows.Scan(&index, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			return err
		}
		if name == "failed_window_start" {
			found = true
			break
		}
	}
	rowsErr := rows.Err()
	closeErr := rows.Close()
	if rowsErr != nil {
		return rowsErr
	}
	if closeErr != nil {
		return closeErr
	}
	if found {
		return nil
	}
	_, err = db.ExecContext(ctx, `ALTER TABLE admins ADD COLUMN failed_window_start INTEGER NOT NULL DEFAULT 0`)
	return err
}

func (s *Store) Close() error {
	var failures []string
	if s.mirror != nil {
		if err := s.mirror.close(); err != nil {
			failures = append(failures, err.Error())
		}
	}
	databaseSet := map[*sql.DB]struct{}{}
	for _, db := range []*sql.DB{s.serverRead, s.serverWrite, s.usersRead, s.usersWrite} {
		databaseSet[db] = struct{}{}
	}
	if s.mirror != nil {
		delete(databaseSet, s.mirror.db)
		delete(databaseSet, s.mirror.readDB)
	}
	for db := range databaseSet {
		if db != nil {
			if err := db.Close(); err != nil {
				failures = append(failures, err.Error())
			}
		}
	}
	if len(failures) > 0 {
		return errors.New(strings.Join(failures, "; "))
	}
	return nil
}

func (s *Store) Driver() string {
	if s == nil || s.driver == "" {
		return "sqlite"
	}
	return s.driver
}

func (s *Store) Ping(ctx context.Context) error {
	return s.CheckDatabase(ctx)
}

// CheckDatabase runs a bounded trivial query on every server and user database handle.
func (s *Store) CheckDatabase(ctx context.Context) error {
	if s == nil {
		return errors.New("database store is unavailable")
	}
	s.checkMu.Lock()
	defer s.checkMu.Unlock()
	if s.migrationPending {
		if err := s.migrate(ctx); err != nil {
			return fmt.Errorf("retry SQLite schema migration: %w", err)
		}
		s.migrationPending = false
	}
	if s.remote && (s.primaryUnavailable || s.serverRead == nil || s.serverWrite == nil || s.usersRead == nil || s.usersWrite == nil) {
		if s.connect == nil {
			return errors.New("remote database reconnect is unavailable")
		}
		handles, err := s.connect(ctx)
		if err != nil {
			if s.mirror != nil && s.IsDegraded() {
				return ErrDatabaseDegraded
			}
			return err
		}
		previousHandles := databaseHandles{serverRead: s.serverRead, serverWrite: s.serverWrite, usersRead: s.usersRead, usersWrite: s.usersWrite}
		previousActive := s.dbHandles()
		wasUnavailable := s.primaryUnavailable
		s.serverRead, s.serverWrite = handles.serverRead, handles.serverWrite
		s.usersRead, s.usersWrite = handles.usersRead, handles.usersWrite
		s.setActiveHandles(handles)
		if err := s.migrate(ctx); err != nil {
			_ = handles.serverRead.Close()
			_ = handles.serverWrite.Close()
			_ = handles.usersRead.Close()
			_ = handles.usersWrite.Close()
			if wasUnavailable {
				s.serverRead, s.serverWrite = previousHandles.serverRead, previousHandles.serverWrite
				s.usersRead, s.usersWrite = previousHandles.usersRead, previousHandles.usersWrite
				s.primaryUnavailable = true
			} else {
				s.serverRead, s.serverWrite, s.usersRead, s.usersWrite = nil, nil, nil, nil
			}
			s.setActiveHandles(previousActive)
			if s.IsDegraded() {
				return ErrDatabaseDegraded
			}
			return err
		}
		if isRegularFile(s.seedServerPath) && isRegularFile(s.seedUsersPath) {
			if err := s.SeedRemoteFromSQLite(ctx, s.seedServerPath, s.seedUsersPath); err != nil {
				_ = handles.serverRead.Close()
				_ = handles.serverWrite.Close()
				_ = handles.usersRead.Close()
				_ = handles.usersWrite.Close()
				if wasUnavailable {
					s.serverRead, s.serverWrite = previousHandles.serverRead, previousHandles.serverWrite
					s.usersRead, s.usersWrite = previousHandles.usersRead, previousHandles.usersWrite
					s.primaryUnavailable = true
				} else {
					s.serverRead, s.serverWrite, s.usersRead, s.usersWrite = nil, nil, nil, nil
				}
				s.setActiveHandles(previousActive)
				if s.IsDegraded() {
					return ErrDatabaseDegraded
				}
				return fmt.Errorf("seed recovered remote database from local SQLite data: %w", err)
			}
		}
		if wasUnavailable && previousHandles.serverRead != nil {
			_ = previousHandles.serverRead.Close()
		}
		s.primaryUnavailable = false
		if s.mirror == nil && s.cachePath != "" {
			if err := s.openLocalMirror(ctx, s.cachePath, s.cacheOptions); err != nil {
				_ = handles.serverRead.Close()
				_ = handles.serverWrite.Close()
				_ = handles.usersRead.Close()
				_ = handles.usersWrite.Close()
				offline := unavailableRemoteStore(filepath.Dir(s.seedServerPath), s.cachePath, s.cacheOptions, s.driver, s.connect)
				s.serverRead, s.serverWrite = offline.serverRead, offline.serverWrite
				s.usersRead, s.usersWrite = offline.usersRead, offline.usersWrite
				s.primaryUnavailable = true
				s.setActiveHandles(offline.active)
				return fmt.Errorf("initialize local SQLite mirror after database recovery: %w", err)
			}
		}
	}
	if !s.remote {
		return probeDatabaseHandles(ctx, s.dbHandles())
	}
	if err := probeDatabaseHandles(ctx, databaseHandles{serverRead: s.serverRead, serverWrite: s.serverWrite, usersRead: s.usersRead, usersWrite: s.usersWrite}); err != nil {
		if s.mirror == nil {
			return err
		}
		if !s.IsDegraded() {
			if switchErr := s.activateMirror(ctx); switchErr != nil {
				return errors.Join(err, switchErr)
			}
		}
		s.reportMirrorDegraded(ctx, err)
		return ErrDatabaseDegraded
	}
	if s.IsDegraded() {
		if err := s.activatePrimary(ctx); err != nil {
			return err
		}
		return nil
	}
	if s.mirror != nil {
		if err := s.syncLocalMirror(ctx); err != nil {
			s.mirror.mu.Lock()
			s.mirror.dirty = true
			s.mirror.mu.Unlock()
			slog.Warn("remote write completed but local SQLite mirror refresh failed; bypassing cached reads", "error", err)
		}
	}
	return nil
}

// ProbeDatabase checks remote availability and switches to a ready local mirror
// immediately when the primary becomes unreachable. It does not synchronize a
// healthy mirror; periodic recovery work remains owned by CheckDatabase.
func (s *Store) ProbeDatabase(ctx context.Context) error {
	if s == nil {
		return errors.New("database store is unavailable")
	}
	s.checkMu.Lock()
	if s.remote && s.primaryUnavailable {
		s.checkMu.Unlock()
		return s.CheckDatabase(ctx)
	}
	defer s.checkMu.Unlock()
	if !s.remote {
		return probeDatabaseHandles(ctx, s.dbHandles())
	}
	if s.IsDegraded() {
		return ErrDatabaseDegraded
	}
	handles := databaseHandles{serverRead: s.serverRead, serverWrite: s.serverWrite, usersRead: s.usersRead, usersWrite: s.usersWrite}
	if err := probeDatabaseHandles(ctx, handles); err != nil {
		if s.mirror == nil {
			return err
		}
		if switchErr := s.activateMirror(ctx); switchErr != nil {
			return errors.Join(err, switchErr)
		}
		s.reportMirrorDegraded(ctx, err)
		return ErrDatabaseDegraded
	}
	return nil
}

func probeDatabaseHandles(ctx context.Context, handles databaseHandles) error {
	for _, db := range []*sql.DB{handles.serverWrite, handles.serverRead, handles.usersWrite, handles.usersRead} {
		if db == nil {
			return errors.New("database handle is unavailable")
		}
		probeContext, cancel := context.WithTimeout(ctx, 2*time.Second)
		var value int
		err := db.QueryRowContext(probeContext, `SELECT 1`).Scan(&value)
		cancel()
		if err != nil {
			return err
		}
		if value != 1 {
			return errors.New("database health query returned an unexpected value")
		}
	}
	return nil
}

func (s *Store) GetOrCreateSecret(ctx context.Context, name string) ([]byte, error) {
	values, err := s.GetOrCreateSecrets(ctx, []string{name})
	if err != nil {
		return nil, err
	}
	return values[name], nil
}

func (s *Store) GetOrCreateSecrets(ctx context.Context, names []string) (map[string][]byte, error) {
	uniqueNames := make([]string, 0, len(names))
	seen := make(map[string]struct{}, len(names))
	for _, name := range names {
		if name == "" {
			return nil, errors.New("secret name is required")
		}
		if _, exists := seen[name]; exists {
			continue
		}
		seen[name] = struct{}{}
		uniqueNames = append(uniqueNames, name)
	}
	columns, err := sqliteTableColumns(ctx, s.dbHandles().serverWrite, "app_secrets")
	if err != nil {
		return nil, fmt.Errorf("inspect application secret schema: %w", err)
	}
	tx, err := s.dbHandles().serverWrite.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin application secret transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	values := make(map[string][]byte, len(uniqueNames))
	for _, name := range uniqueNames {
		var encoded string
		err = tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = ?`, name).Scan(&encoded)
		if errors.Is(err, sql.ErrNoRows) {
			secret := make([]byte, 32)
			if _, err := rand.Read(secret); err != nil {
				return nil, fmt.Errorf("generate application secret %q: %w", name, err)
			}
			encoded = base64.StdEncoding.EncodeToString(secret)
			now := time.Now().UTC().Format(time.RFC3339)
			if columns["key"] {
				_, err = tx.ExecContext(ctx, `INSERT INTO app_secrets (key, name, value, version, updated_at) VALUES (?, ?, ?, 1, ?) ON CONFLICT(key) DO NOTHING`, name, name, encoded, now)
			} else {
				_, err = tx.ExecContext(ctx, `INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, 1, ?) ON CONFLICT(name) DO NOTHING`, name, encoded, now)
			}
			if err != nil {
				return nil, fmt.Errorf("insert application secret %q: %w", name, err)
			}
			if err := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = ?`, name).Scan(&encoded); err != nil {
				return nil, fmt.Errorf("read inserted application secret %q: %w", name, err)
			}
		} else if err != nil {
			return nil, fmt.Errorf("read application secret %q: %w", name, err)
		}
		if s.IsDegraded() {
			encoded, err = s.decodeMirrorSecret(encoded)
			if err != nil {
				return nil, fmt.Errorf("decode mirrored application secret %q: %w", name, err)
			}
		}
		secret, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(secret) != 32 {
			return nil, fmt.Errorf("stored application secret %q is invalid", name)
		}
		values[name] = secret
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit application secret transaction: %w", err)
	}
	return values, nil
}

func (s *Store) ReadAppSecret(ctx context.Context, name string) (string, bool, error) {
	var value string
	err := s.queryRowForQuery(ctx, s.dbHandles().serverRead, `SELECT value FROM app_secrets WHERE name = ?`, name).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("read application secret %q: %w", name, err)
	}
	if s.IsDegraded() {
		value, err = s.decodeMirrorSecret(value)
		if err != nil {
			return "", false, fmt.Errorf("decode mirrored application secret %q: %w", name, err)
		}
	}
	return value, true, nil
}

func (s *Store) EnsureSetupToken(path string) (string, error) {
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return "", errors.New("setup token hash is not a regular file")
		}
		if err := os.Chmod(path, 0600); err != nil {
			return "", fmt.Errorf("secure setup token hash: %w", err)
		}
		return "", nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read setup token hash: %w", err)
	}
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		return "", fmt.Errorf("generate setup token: %w", err)
	}
	plain := hex.EncodeToString(token)
	hash := sha256.Sum256([]byte(plain))
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return "", fmt.Errorf("create setup token directory: %w", err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", fmt.Errorf("create setup token hash: %w", err)
	}
	_, writeErr := fmt.Fprintln(file, hex.EncodeToString(hash[:]))
	closeErr := file.Close()
	if writeErr != nil {
		return "", fmt.Errorf("write setup token hash: %w", writeErr)
	}
	if closeErr != nil {
		return "", fmt.Errorf("close setup token hash: %w", closeErr)
	}
	return plain, nil
}

func (s *Store) SetupTokenValid(path, candidate string) bool {
	if candidate == "" {
		return false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	expected, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return false
	}
	actual := sha256.Sum256([]byte(candidate))
	return len(expected) == len(actual) && subtle.ConstantTimeCompare(expected, actual[:]) == 1
}

func (s *Store) SetupComplete(ctx context.Context) (bool, error) {
	var count int
	if err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT COUNT(*) FROM admins WHERE role IN ('superadmin', 'admin') AND enabled = 1`).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

func (s *Store) CreateAdmin(ctx context.Context, username, email, passwordHash string) (Admin, error) {
	username = strings.TrimSpace(username)
	email = strings.TrimSpace(email)
	if len(username) < 3 || len(username) > 64 || ReservedAdminUsername(username) || email == "" || passwordHash == "" {
		return Admin{}, errors.New("username, email, or password does not meet requirements")
	}
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return Admin{}, err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, `INSERT INTO admins (username, password, email, password_changed_at, role, source, enabled) VALUES (?, ?, ?, ?, 'superadmin', 'local', 0)`, username, passwordHash, email, time.Now().Unix())
	if err != nil {
		return Admin{}, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return Admin{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO admin_preferences (admin_id) VALUES (?)`, id); err != nil {
		return Admin{}, err
	}
	if err := tx.Commit(); err != nil {
		return Admin{}, err
	}
	return Admin{ID: id, Username: username, Role: "superadmin"}, nil
}

func (s *Store) ActivateAdmin(ctx context.Context, adminID int64) error {
	result, err := s.dbHandles().usersWrite.ExecContext(ctx, `UPDATE admins SET enabled = 1, updated_at = ? WHERE id = ? AND enabled = 0`, time.Now().Unix(), adminID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return errors.New("pending administrator could not be activated")
	}
	return nil
}

func (s *Store) PendingAdmin(ctx context.Context, username string) (Admin, error) {
	var admin Admin
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT id, username, role FROM admins WHERE username = ? COLLATE NOCASE AND enabled = 0`, username).Scan(&admin.ID, &admin.Username, &admin.Role)
	return admin, err
}

func (s *Store) CreateAdminToken(ctx context.Context, adminID int64) (string, error) {
	raw, err := randomBase62(32)
	if err != nil {
		return "", err
	}
	token := "adm_" + raw
	hash := sha256.Sum256([]byte(token))
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM tokens WHERE owner_type = 'admin' AND owner_id = ? AND name = 'default'`, adminID); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope) VALUES ('admin', ?, 'default', ?, ?, ?, 'global')`, adminID, hex.EncodeToString(hash[:]), token[:8], token[len(token)-4:]); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return token, nil
}

func (s *Store) CreateAdminLoginToken(ctx context.Context, adminID int64, now time.Time) (string, AdminToken, error) {
	if adminID <= 0 {
		return "", AdminToken{}, errors.New("administrator id is required")
	}
	raw, err := randomBase62(32)
	if err != nil {
		return "", AdminToken{}, err
	}
	token := "adm_" + raw
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", AdminToken{}, fmt.Errorf("generate administrator login token name: %w", err)
	}
	name := "login-" + hex.EncodeToString(suffix[:])
	hash := sha256.Sum256([]byte(token))
	now = now.UTC().Truncate(time.Second)
	expiresAt := now.Add(24 * time.Hour)
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return "", AdminToken{}, fmt.Errorf("begin administrator login transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := updateAdminLoginTx(ctx, tx, adminID, now); err != nil {
		return "", AdminToken{}, err
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at, created_at) VALUES ('admin', ?, ?, ?, ?, ?, 'global', ?, ?)`, adminID, name, hex.EncodeToString(hash[:]), token[:8], token[len(token)-4:], expiresAt.Unix(), now.Unix())
	if err != nil {
		return "", AdminToken{}, fmt.Errorf("create administrator login token: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return "", AdminToken{}, fmt.Errorf("read administrator login token id: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return "", AdminToken{}, fmt.Errorf("commit administrator login transaction: %w", err)
	}
	return token, AdminToken{ID: id, Name: name, Scope: "global", TokenPrefix: token[:8], TokenLast4: token[len(token)-4:], ExpiresAt: &expiresAt, CreatedAt: now, Login: true}, nil
}

func (s *Store) AdminForToken(ctx context.Context, token string) (Admin, error) {
	if len(token) != 36 || !strings.HasPrefix(token, "adm_") {
		return Admin{}, ErrAdminTokenInvalid
	}
	hash := sha256.Sum256([]byte(token))
	want := []byte(hex.EncodeToString(hash[:]))
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().usersRead, `SELECT a.id, a.username, a.role, t.token_hash, t.expires_at, t.scope, t.id
		FROM tokens t JOIN admins a ON a.id = t.owner_id
		WHERE t.owner_type = 'admin' AND t.token_prefix = ? AND a.enabled = 1`, token[:8])
	if err != nil {
		return Admin{}, fmt.Errorf("look up administrator token: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var matched Admin
	var matchedID int64
	for rows.Next() {
		var admin Admin
		var storedHash, scope string
		var expiresAt sql.NullInt64
		var tokenID int64
		if err := rows.Scan(&admin.ID, &admin.Username, &admin.Role, &storedHash, &expiresAt, &scope, &tokenID); err != nil {
			return Admin{}, fmt.Errorf("read administrator token: %w", err)
		}
		valid := subtle.ConstantTimeCompare([]byte(storedHash), want) == 1
		if valid && (scope == "global" || scope == "read-write" || scope == "read") && (!expiresAt.Valid || expiresAt.Int64 > time.Now().UTC().Unix()) {
			admin.TokenScope = scope
			matched = admin
			matchedID = tokenID
		}
	}
	if err := rows.Err(); err != nil {
		return Admin{}, fmt.Errorf("iterate administrator tokens: %w", err)
	}
	if matchedID == 0 {
		return Admin{}, ErrAdminTokenInvalid
	}
	if _, err := s.dbHandles().usersWrite.ExecContext(ctx, `UPDATE tokens SET last_used_at = ? WHERE id = ?`, time.Now().UTC().Unix(), matchedID); err != nil {
		return Admin{}, fmt.Errorf("record administrator token use: %w", err)
	}
	return matched, nil
}

func (s *Store) CreateNamedAdminToken(ctx context.Context, adminID int64, name, scope string, expiresAt *time.Time) (string, error) {
	name = strings.TrimSpace(name)
	if adminID <= 0 || name == "" || strings.EqualFold(name, "login") || strings.HasPrefix(strings.ToLower(name), "login-") || len(name) > 80 || strings.ContainsAny(name, "\r\n\x00") {
		return "", errors.New("invalid administrator token name")
	}
	if scope != "global" && scope != "read-write" && scope != "read" {
		return "", errors.New("invalid administrator token scope")
	}
	if expiresAt != nil && !expiresAt.After(time.Now().UTC()) {
		return "", errors.New("administrator token expiry must be in the future")
	}
	raw, err := randomBase62(32)
	if err != nil {
		return "", err
	}
	token := "adm_" + raw
	hash := sha256.Sum256([]byte(token))
	var expiry any
	if expiresAt != nil {
		expiry = expiresAt.UTC().Unix()
	}
	_, err = s.dbHandles().usersWrite.ExecContext(ctx, `INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at) VALUES ('admin', ?, ?, ?, ?, ?, ?, ?)`, adminID, name, hex.EncodeToString(hash[:]), token[:8], token[len(token)-4:], scope, expiry)
	if err != nil {
		return "", fmt.Errorf("create administrator token: %w", err)
	}
	return token, nil
}

func (s *Store) CreateOrRotateAdminProfileToken(ctx context.Context, adminID int64, defaultExpiry, maxExpiry time.Duration) (string, AdminToken, bool, error) {
	if adminID <= 0 {
		return "", AdminToken{}, false, errors.New("administrator id is required")
	}
	now := time.Now().UTC().Truncate(time.Second)
	raw, err := randomBase62(32)
	if err != nil {
		return "", AdminToken{}, false, err
	}
	tokenValue := "adm_" + raw
	hash := sha256.Sum256([]byte(tokenValue))
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return "", AdminToken{}, false, err
	}
	defer func() { _ = tx.Rollback() }()
	var token AdminToken
	var expiry sql.NullInt64
	var createdAt int64
	var lastUsedAt sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT id, scope, expires_at, created_at, last_used_at FROM tokens WHERE owner_type = 'admin' AND owner_id = ? AND name = 'profile'`, adminID).Scan(&token.ID, &token.Scope, &expiry, &createdAt, &lastUsedAt)
	created := errors.Is(err, sql.ErrNoRows)
	if err != nil && !created {
		return "", AdminToken{}, false, fmt.Errorf("read administrator profile token: %w", err)
	}
	if created {
		token.Name = "profile"
		token.Scope = "global"
		token.CreatedAt = now
		if defaultExpiry > 0 {
			if maxExpiry > 0 && defaultExpiry > maxExpiry {
				defaultExpiry = maxExpiry
			}
			expires := now.Add(defaultExpiry).Unix()
			expiry = sql.NullInt64{Int64: expires, Valid: true}
		}
		token.ExpiresAt = nullableUnixTime(expiry)
		result, insertErr := tx.ExecContext(ctx, `INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at) VALUES ('admin', ?, 'profile', ?, ?, ?, 'global', ?)`, adminID, hex.EncodeToString(hash[:]), tokenValue[:8], tokenValue[len(tokenValue)-4:], nullableUnixValue(expiry))
		if insertErr != nil {
			return "", AdminToken{}, false, fmt.Errorf("create administrator profile token: %w", insertErr)
		}
		id, idErr := result.LastInsertId()
		if idErr != nil {
			return "", AdminToken{}, false, fmt.Errorf("read administrator profile token id: %w", idErr)
		}
		token.ID = id
	} else {
		token.Name = "profile"
		token.CreatedAt = time.Unix(createdAt, 0).UTC()
		if lastUsedAt.Valid {
			value := time.Unix(lastUsedAt.Int64, 0).UTC()
			token.LastUsedAt = &value
		}
		if expiry.Valid && maxExpiry > 0 {
			capExpiry := now.Add(maxExpiry).Unix()
			if expiry.Int64 > capExpiry {
				expiry.Int64 = capExpiry
			}
		}
		token.ExpiresAt = nullableUnixTime(expiry)
		if _, err := tx.ExecContext(ctx, `UPDATE tokens SET token_hash = ?, token_prefix = ?, token_last4 = ?, expires_at = ? WHERE id = ? AND owner_type = 'admin' AND owner_id = ?`, hex.EncodeToString(hash[:]), tokenValue[:8], tokenValue[len(tokenValue)-4:], nullableUnixValue(expiry), token.ID, adminID); err != nil {
			return "", AdminToken{}, false, fmt.Errorf("rotate administrator profile token: %w", err)
		}
	}
	token.TokenPrefix = tokenValue[:8]
	token.TokenLast4 = tokenValue[len(tokenValue)-4:]
	if err := tx.Commit(); err != nil {
		return "", AdminToken{}, false, fmt.Errorf("save administrator profile token: %w", err)
	}
	return tokenValue, token, created, nil
}

func (s *Store) AdoptAdminProfileToken(ctx context.Context, adminID int64, value string) (bool, error) {
	value = strings.TrimSpace(value)
	if adminID <= 0 || len(value) != 36 || !strings.HasPrefix(value, "adm_") {
		return false, nil
	}
	hash := sha256.Sum256([]byte(value))
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().usersRead, `SELECT id, name, token_hash, scope, expires_at FROM tokens WHERE owner_type = 'admin' AND owner_id = ? AND token_prefix = ?`, adminID, value[:8])
	if err != nil {
		return false, fmt.Errorf("look up administrator profile token: %w", err)
	}
	var tokenID int64
	var tokenName, tokenScope string
	var expiry sql.NullInt64
	for rows.Next() {
		var id int64
		var name, storedHash, scope string
		var expires sql.NullInt64
		if err := rows.Scan(&id, &name, &storedHash, &scope, &expires); err != nil {
			_ = rows.Close()
			return false, fmt.Errorf("read administrator profile token: %w", err)
		}
		if subtle.ConstantTimeCompare([]byte(storedHash), []byte(hex.EncodeToString(hash[:]))) == 1 {
			tokenID, tokenName, tokenScope, expiry = id, name, scope, expires
		}
	}
	rowsErr := rows.Err()
	closeErr := rows.Close()
	if rowsErr != nil {
		return false, fmt.Errorf("iterate administrator profile tokens: %w", rowsErr)
	}
	if closeErr != nil {
		return false, fmt.Errorf("close administrator profile token query: %w", closeErr)
	}
	if tokenID == 0 || tokenName == "login" || strings.HasPrefix(tokenName, "login-") || tokenScope == "agent" || (expiry.Valid && expiry.Int64 <= time.Now().UTC().Unix()) {
		return false, nil
	}
	if tokenName == "profile" {
		return true, nil
	}
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM tokens WHERE owner_type = 'admin' AND owner_id = ? AND name = 'profile'`, adminID); err != nil {
		return false, fmt.Errorf("replace administrator profile token: %w", err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE tokens SET name = 'profile' WHERE id = ? AND owner_type = 'admin' AND owner_id = ?`, tokenID, adminID)
	if err != nil {
		return false, fmt.Errorf("adopt administrator profile token: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("save administrator profile token: %w", err)
	}
	return true, nil
}

func (s *Store) AdminTokens(ctx context.Context, adminID int64) ([]AdminToken, error) {
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().usersRead, `SELECT id, name, scope, token_prefix, token_last4, expires_at, last_used_at, created_at FROM tokens WHERE owner_type = 'admin' AND owner_id = ? ORDER BY created_at DESC, id DESC`, adminID)
	if err != nil {
		return nil, fmt.Errorf("list administrator tokens: %w", err)
	}
	defer func() { _ = rows.Close() }()
	result := make([]AdminToken, 0)
	for rows.Next() {
		var token AdminToken
		var expiresAt, lastUsedAt sql.NullInt64
		var createdAt int64
		if err := rows.Scan(&token.ID, &token.Name, &token.Scope, &token.TokenPrefix, &token.TokenLast4, &expiresAt, &lastUsedAt, &createdAt); err != nil {
			return nil, fmt.Errorf("read administrator tokens: %w", err)
		}
		token.CreatedAt = time.Unix(createdAt, 0).UTC()
		token.Login = strings.HasPrefix(token.Name, "login-")
		if expiresAt.Valid {
			value := time.Unix(expiresAt.Int64, 0).UTC()
			token.ExpiresAt = &value
		}
		if lastUsedAt.Valid {
			value := time.Unix(lastUsedAt.Int64, 0).UTC()
			token.LastUsedAt = &value
		}
		result = append(result, token)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate administrator tokens: %w", err)
	}
	return result, nil
}

func (s *Store) RevokeAdminToken(ctx context.Context, adminID, tokenID int64) (bool, error) {
	result, err := s.dbHandles().usersWrite.ExecContext(ctx, `DELETE FROM tokens WHERE id = ? AND owner_type = 'admin' AND owner_id = ?`, tokenID, adminID)
	if err != nil {
		return false, fmt.Errorf("revoke administrator token: %w", err)
	}
	changed, err := result.RowsAffected()
	return changed == 1, err
}

func (s *Store) RecordAuditEvent(ctx context.Context, action, actorID, actorIP, targetID, details string) error {
	if action == "" || actorID == "" {
		return errors.New("audit action and actor are required")
	}
	_, err := s.dbHandles().serverWrite.ExecContext(ctx, `INSERT INTO audit_log (category, action, actor_type, actor_id, actor_ip, target_type, target_id, details) VALUES ('security', ?, 'admin', ?, ?, 'api_token', ?, ?)`, action, actorID, actorIP, targetID, details)
	if err != nil {
		return fmt.Errorf("record audit event %s: %w", action, err)
	}
	return nil
}

func (s *Store) RecordSecurityEvent(ctx context.Context, action, actorID, actorIP, details string) error {
	_, err := s.dbHandles().serverWrite.ExecContext(ctx, `INSERT INTO audit_log (category, action, actor_type, actor_id, actor_ip, details) VALUES ('security', ?, 'admin', ?, ?, ?)`, action, actorID, actorIP, details)
	if err != nil {
		return fmt.Errorf("record security audit event: %w", err)
	}
	return nil
}

func (s *Store) RecordPasswordResetEvent(ctx context.Context, action, actorIP, adminID string) error {
	if action != "user.password_reset_requested" && action != "user.password_reset_completed" {
		return errors.New("invalid password reset audit action")
	}
	var targetID any
	if adminID != "" {
		targetID = adminID
	}
	_, err := s.dbHandles().serverWrite.ExecContext(ctx, `INSERT INTO audit_log (category, action, actor_type, actor_id, actor_ip, target_type, target_id) VALUES ('security', ?, 'system', 'system', ?, 'admin', ?)`, action, actorIP, targetID)
	if err != nil {
		return fmt.Errorf("record password reset event %s: %w", action, err)
	}
	return nil
}

// RecordSystemEvent stores an application lifecycle event in the operations log.
func (s *Store) RecordSystemEvent(ctx context.Context, action, details string) error {
	if (!strings.HasPrefix(action, "server.") && !strings.HasPrefix(action, "db.")) || strings.ContainsAny(action, "\r\n\x00") {
		return errors.New("invalid system audit action")
	}
	_, err := s.dbHandles().serverWrite.ExecContext(ctx, `INSERT INTO audit_log (category, action, actor_type, actor_id, actor_ip, details) VALUES ('operations', ?, 'system', 'system', '', ?)`, action, details)
	if err != nil {
		return fmt.Errorf("record system audit event %s: %w", action, err)
	}
	return nil
}

// RecordConfigUpdatedEvent writes a system-owned configuration change audit record.
func (s *Store) RecordConfigUpdatedEvent(ctx context.Context, keys []string) error {
	if len(keys) == 0 {
		return errors.New("configuration update keys are required")
	}
	orderedKeys := append([]string(nil), keys...)
	sort.Strings(orderedKeys)
	for _, key := range orderedKeys {
		if key == "" || strings.ContainsAny(key, ",\r\n\x00") {
			return errors.New("configuration update key is invalid")
		}
	}
	details := strings.Join(orderedKeys, ",")
	_, err := s.dbHandles().serverWrite.ExecContext(ctx, `INSERT INTO audit_log (category, action, actor_type, actor_id, details) VALUES ('configuration', 'config.updated', 'system', 'system', ?)`, details)
	if err != nil {
		return fmt.Errorf("record configuration update event: %w", err)
	}
	return nil
}

func (s *Store) RotateAdminToken(ctx context.Context, adminID, tokenID int64, maxExpiry time.Duration) (string, AdminToken, bool, error) {
	raw, err := randomBase62(32)
	if err != nil {
		return "", AdminToken{}, false, err
	}
	token := "adm_" + raw
	hash := sha256.Sum256([]byte(token))
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return "", AdminToken{}, false, err
	}
	defer func() { _ = tx.Rollback() }()
	var result AdminToken
	var expiresAt, lastUsedAt sql.NullInt64
	var createdAt int64
	err = tx.QueryRowContext(ctx, `SELECT name, scope, expires_at, last_used_at, created_at FROM tokens WHERE id = ? AND owner_type = 'admin' AND owner_id = ?`, tokenID, adminID).Scan(&result.Name, &result.Scope, &expiresAt, &lastUsedAt, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return "", AdminToken{}, false, nil
	}
	if err != nil {
		return "", AdminToken{}, false, fmt.Errorf("read administrator token for rotation: %w", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	result.ID = tokenID
	result.CreatedAt = time.Unix(createdAt, 0).UTC()
	if lastUsedAt.Valid {
		value := time.Unix(lastUsedAt.Int64, 0).UTC()
		result.LastUsedAt = &value
	}
	if expiresAt.Valid {
		if maxExpiry > 0 {
			capExpiry := now.Add(maxExpiry).Unix()
			if expiresAt.Int64 > capExpiry {
				expiresAt.Int64 = capExpiry
			}
		}
		value := time.Unix(expiresAt.Int64, 0).UTC()
		result.ExpiresAt = &value
	}
	updated, err := tx.ExecContext(ctx, `UPDATE tokens SET token_hash = ?, token_prefix = ?, token_last4 = ?, expires_at = ? WHERE id = ? AND owner_type = 'admin' AND owner_id = ?`, hex.EncodeToString(hash[:]), token[:8], token[len(token)-4:], nullableUnixValue(expiresAt), tokenID, adminID)
	if err != nil {
		return "", AdminToken{}, false, fmt.Errorf("rotate administrator token: %w", err)
	}
	changed, err := updated.RowsAffected()
	if err != nil || changed != 1 {
		return "", AdminToken{}, false, err
	}
	result.TokenPrefix = token[:8]
	result.TokenLast4 = token[len(token)-4:]
	if err := tx.Commit(); err != nil {
		return "", AdminToken{}, false, fmt.Errorf("save administrator token rotation: %w", err)
	}
	return token, result, true, nil
}

func nullableUnixTime(value sql.NullInt64) *time.Time {
	if !value.Valid {
		return nil
	}
	result := time.Unix(value.Int64, 0).UTC()
	return &result
}

func nullableUnixValue(value sql.NullInt64) any {
	if !value.Valid {
		return nil
	}
	return value.Int64
}

func randomBase62(size int) (string, error) {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	output := make([]byte, 0, size)
	buffer := make([]byte, size*2)
	for len(output) < size {
		if _, err := rand.Read(buffer); err != nil {
			return "", err
		}
		for _, value := range buffer {
			if value >= 248 {
				continue
			}
			output = append(output, alphabet[int(value)%len(alphabet)])
			if len(output) == size {
				break
			}
		}
	}
	return string(output), nil
}

func (s *Store) UpdateLastLogin(ctx context.Context, adminID int64) error {
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := updateAdminLoginTx(ctx, tx, adminID, time.Now().UTC()); err != nil {
		return err
	}
	return tx.Commit()
}

func updateAdminLoginTx(ctx context.Context, tx *sql.Tx, adminID int64, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM account_login_failures WHERE admin_id = ?`, adminID); err != nil {
		return fmt.Errorf("reset administrator login failures: %w", err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE admins SET last_login = ?, failed_attempts = 0, failed_window_start = 0, locked_until = NULL, updated_at = ? WHERE id = ? AND enabled = 1`, now.UTC().Unix(), now.UTC().Unix(), adminID)
	if err != nil {
		return fmt.Errorf("update administrator login state: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read administrator login update count: %w", err)
	}
	if changed != 1 {
		return errors.New("administrator login state was not updated")
	}
	return nil
}

func (s *Store) RecordLoginFailure(ctx context.Context, username string) (bool, error) {
	result, err := s.RecordLoginFailureWithSettings(ctx, username, time.Now().UTC(), AccountLockoutSettings{
		SoftAttempts: 5, SoftWindow: 15 * time.Minute, SoftDuration: 15 * time.Minute,
		HardAttempts: 10, HardWindow: time.Hour, HardDuration: time.Hour,
		PermanentAttempts: 15, PermanentWindow: 24 * time.Hour,
	})
	return result.Locked, err
}

func (s *Store) RecordLoginFailureWithSettings(ctx context.Context, username string, now time.Time, settings AccountLockoutSettings) (AccountLockoutResult, error) {
	if settings.SoftAttempts < 1 || settings.HardAttempts < settings.SoftAttempts || settings.PermanentAttempts < settings.HardAttempts ||
		settings.SoftWindow <= 0 || settings.HardWindow <= 0 || settings.PermanentWindow <= 0 || settings.SoftDuration <= 0 || settings.HardDuration <= 0 {
		return AccountLockoutResult{}, errors.New("invalid account lockout settings")
	}
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return AccountLockoutResult{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var id int64
	var lockedUntil int64
	err = tx.QueryRowContext(ctx, `SELECT id, COALESCE(locked_until, 0) FROM admins WHERE username = ? COLLATE NOCASE`, username).Scan(&id, &lockedUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return AccountLockoutResult{}, nil
	}
	if err != nil {
		return AccountLockoutResult{}, err
	}
	now = now.UTC()
	nowUnix := now.Unix()
	if _, err := tx.ExecContext(ctx, `INSERT INTO account_login_failures (admin_id, failed_at) VALUES (?, ?)`, id, nowUnix); err != nil {
		return AccountLockoutResult{}, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM account_login_failures WHERE admin_id = ? AND failed_at < ?`, id, now.Add(-settings.PermanentWindow).Unix()); err != nil {
		return AccountLockoutResult{}, err
	}
	var softCount, hardCount, permanentCount int
	err = tx.QueryRowContext(ctx, `SELECT
		SUM(CASE WHEN failed_at >= ? THEN 1 ELSE 0 END),
		SUM(CASE WHEN failed_at >= ? THEN 1 ELSE 0 END),
		COUNT(*)
		FROM account_login_failures WHERE admin_id = ?`,
		now.Add(-settings.SoftWindow).Unix(), now.Add(-settings.HardWindow).Unix(), id).Scan(&softCount, &hardCount, &permanentCount)
	if err != nil {
		return AccountLockoutResult{}, err
	}
	result := AccountLockoutResult{}
	newLock := lockedUntil
	switch {
	case permanentCount >= settings.PermanentAttempts:
		newLock = int64(^uint64(0) >> 1)
		result.Event = "security.account_locked"
		result.Attempts = permanentCount
		result.Duration = 0
	case hardCount >= settings.HardAttempts:
		candidate := now.Add(settings.HardDuration).Unix()
		if candidate > newLock {
			newLock = candidate
			result.Event = "security.account_hard_locked"
		}
		result.Attempts = hardCount
		result.Duration = settings.HardDuration
	case softCount >= settings.SoftAttempts:
		candidate := now.Add(settings.SoftDuration).Unix()
		if candidate > newLock {
			newLock = candidate
			result.Event = "security.account_soft_locked"
		}
		result.Attempts = softCount
		result.Duration = settings.SoftDuration
	}
	if _, err := tx.ExecContext(ctx, `UPDATE admins SET failed_attempts = ?, failed_window_start = ?, locked_until = NULLIF(?, 0), updated_at = ? WHERE id = ?`, permanentCount, now.Add(-settings.PermanentWindow).Unix(), newLock, nowUnix, id); err != nil {
		return AccountLockoutResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return AccountLockoutResult{}, err
	}
	result.Locked = newLock > nowUnix
	if result.Locked {
		result.LockedUntil = time.Unix(newLock, 0).UTC()
	}
	return result, nil
}

func (s *Store) RecordAutomaticIPBlock(ctx context.Context, value string, reason string, now time.Time, firstDuration, maxDuration time.Duration, escalation bool) (IPBlock, error) {
	if firstDuration <= 0 || maxDuration < firstDuration || reason == "" || len(reason) > 500 {
		return IPBlock{}, ErrInvalidIPBlock
	}
	if err := s.ensureIPBlocks(ctx); err != nil {
		return IPBlock{}, err
	}
	network, ip, cidr, err := NormalizeIPBlock(value)
	if err != nil {
		return IPBlock{}, err
	}
	now = now.UTC()
	if _, err := s.dbHandles().serverWrite.ExecContext(ctx, `UPDATE ip_blocks SET released_at = expires_at WHERE network = ? AND released_at IS NULL AND expires_at IS NOT NULL AND expires_at <= ? AND type IN ('temporary', 'extended')`, network, now.Unix()); err != nil {
		return IPBlock{}, err
	}
	tx, err := s.dbHandles().serverWrite.BeginTx(ctx, nil)
	if err != nil {
		return IPBlock{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var weekCount, dayCount int
	if err := tx.QueryRowContext(ctx, `SELECT
		COALESCE(SUM(CASE WHEN blocked_at >= ? THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN blocked_at >= ? THEN 1 ELSE 0 END), 0)
		FROM ip_blocks WHERE network = ? AND auto_blocked = 1`, now.Add(-7*24*time.Hour).Unix(), now.Add(-24*time.Hour).Unix(), network).Scan(&weekCount, &dayCount); err != nil {
		return IPBlock{}, err
	}
	var activeOffenses int
	var activeType string
	var currentExpiry sql.NullInt64
	var id int64
	activeErr := tx.QueryRowContext(ctx, `SELECT id, type, expires_at, offense_count FROM ip_blocks WHERE network = ? AND released_at IS NULL LIMIT 1`, network).Scan(&id, &activeType, &currentExpiry, &activeOffenses)
	if activeErr != nil && !errors.Is(activeErr, sql.ErrNoRows) {
		return IPBlock{}, activeErr
	}
	if activeErr == nil && activeType == "permanent" {
		return scanIPBlock(tx.QueryRowContext(ctx, `SELECT ip, COALESCE(cidr, ''), type, reason, blocked_at, expires_at, offense_count, auto_blocked, COALESCE(blocked_by, '') FROM ip_blocks WHERE id = ?`, id))
	}
	offenses := weekCount + 1
	if activeErr == nil && activeOffenses+1 > offenses {
		offenses = activeOffenses + 1
	}
	duration := firstDuration
	if escalation {
		switch {
		case offenses >= 4:
			duration = 7 * 24 * time.Hour
		case offenses >= 3:
			duration = 24 * time.Hour
		case offenses >= 2 && dayCount >= 1:
			duration = 4 * time.Hour
		}
	}
	if duration > maxDuration {
		duration = maxDuration
	}
	blockType := "temporary"
	if offenses > 1 {
		blockType = "extended"
	}
	expiresAt := now.Add(duration)
	if activeErr == nil && currentExpiry.Valid {
		base := time.Unix(currentExpiry.Int64, 0).UTC()
		if base.After(expiresAt) {
			expiresAt = base
		}
	}
	block := IPBlock{IP: ip, CIDR: cidr, Type: blockType, Reason: reason, BlockedAt: now, ExpiresAt: &expiresAt, OffenseCount: offenses, AutoBlocked: true}
	if activeErr == nil {
		if _, err := tx.ExecContext(ctx, `UPDATE ip_blocks SET type = ?, reason = ?, blocked_at = ?, expires_at = ?, offense_count = ?, auto_blocked = 1, blocked_by = NULL WHERE id = ?`, block.Type, block.Reason, now.Unix(), expiresAt.Unix(), block.OffenseCount, id); err != nil {
			return IPBlock{}, err
		}
	} else {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ip_blocks (network, ip, cidr, type, reason, blocked_at, expires_at, offense_count, auto_blocked) VALUES (?, ?, NULLIF(?, ''), ?, ?, ?, ?, ?, 1)`, network, ip, cidr, block.Type, block.Reason, now.Unix(), expiresAt.Unix(), block.OffenseCount); err != nil {
			return IPBlock{}, err
		}
	}
	details := fmt.Sprintf(`{"ip":%q,"cidr":%q,"type":%q,"reason":%q,"duration":%q,"source":"auto"}`, block.IP, block.CIDR, block.Type, block.Reason, duration.String())
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_log (category, action, actor_type, actor_id, actor_ip, target_type, target_id, details) VALUES ('security', 'security.ip_blocked', 'system', 'system', '', 'ip', ?, ?)`, network, details); err != nil {
		return IPBlock{}, err
	}
	if err := tx.Commit(); err != nil {
		return IPBlock{}, err
	}
	return block, nil
}

func (s *Store) DeleteIPBlockHistoryBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	if err := s.ensureIPBlocks(ctx); err != nil {
		return 0, err
	}
	result, err := s.dbHandles().serverWrite.ExecContext(ctx, `DELETE FROM ip_blocks WHERE type != 'permanent' AND ((released_at IS NOT NULL AND released_at < ?) OR (released_at IS NULL AND expires_at IS NOT NULL AND expires_at < ?))`, cutoff.UTC().Unix(), cutoff.UTC().Unix())
	if err != nil {
		return 0, fmt.Errorf("delete expired IP block history: %w", err)
	}
	return result.RowsAffected()
}

func (s *Store) DeleteClosedSecurityReportsBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	result, err := s.dbHandles().serverWrite.ExecContext(ctx, `DELETE FROM security_reports WHERE closed_at IS NOT NULL AND closed_at < ?`, cutoff.UTC().Unix())
	if err != nil {
		return 0, fmt.Errorf("delete closed security reports: %w", err)
	}
	return result.RowsAffected()
}

func (s *Store) AdminLoginLocked(ctx context.Context, adminID int64) (bool, error) {
	var lockedUntil int64
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT COALESCE(locked_until, 0) FROM admins WHERE id = ? AND enabled = 1`, adminID).Scan(&lockedUntil)
	if err != nil {
		return false, err
	}
	return lockedUntil > time.Now().Unix(), nil
}

func (s *Store) AuthenticateAdmin(ctx context.Context, username string) (Admin, string, error) {
	var admin Admin
	var hash string
	var enabled int
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT id, username, role, password, enabled FROM admins WHERE username = ? COLLATE NOCASE`, username).Scan(&admin.ID, &admin.Username, &admin.Role, &hash, &enabled)
	if errors.Is(err, sql.ErrNoRows) {
		err = s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT id, username, role, password, enabled FROM admins WHERE email = ? COLLATE NOCASE`, username).Scan(&admin.ID, &admin.Username, &admin.Role, &hash, &enabled)
	}
	if err != nil {
		return Admin{}, "", err
	}
	if enabled != 1 {
		return Admin{}, "", sql.ErrNoRows
	}
	return admin, hash, nil
}

func (s *Store) PrimaryAdmin(ctx context.Context) (Admin, error) {
	var admin Admin
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT id, username, role FROM admins WHERE role = 'superadmin' AND enabled = 1 ORDER BY id LIMIT 1`).Scan(&admin.ID, &admin.Username, &admin.Role)
	return admin, err
}

func (s *Store) CreateSession(ctx context.Context, admin Admin, token, ipAddress, userAgent string) error {
	return s.CreateSessionWithSource(ctx, admin, token, ipAddress, userAgent, "password", "local")
}

func (s *Store) CreateSessionWithMethod(ctx context.Context, admin Admin, token, ipAddress, userAgent, method string) error {
	return s.CreateSessionWithSource(ctx, admin, token, ipAddress, userAgent, method, "local")
}

func (s *Store) CreateSessionWithSource(ctx context.Context, admin Admin, token, ipAddress, userAgent, method, source string) error {
	return s.CreateSessionWithExternalIdentity(ctx, admin, token, ipAddress, userAgent, method, source, "", "")
}

func (s *Store) CreateSessionWithExternalIdentity(ctx context.Context, admin Admin, token, ipAddress, userAgent, method, source, idpSID, idpSub string) error {
	return s.CreateSessionWithOIDCIdentity(ctx, admin, token, ipAddress, userAgent, method, source, idpSID, idpSub, "")
}

func (s *Store) CreateSessionWithOIDCIdentity(ctx context.Context, admin Admin, token, ipAddress, userAgent, method, source, idpSID, idpSub, encryptedRefreshToken string) error {
	if method != "password" && method != "server_token" && method != "oidc" && method != "ldap" && method != "saml" && method != "2fa" && method != "passkey" {
		return errors.New("unsupported administrator authentication method")
	}
	if source == "" {
		return errors.New("administrator session source is required")
	}
	if encryptedRefreshToken != "" && !strings.HasPrefix(source, "oidc:") {
		return errors.New("refresh tokens are only valid for OIDC sessions")
	}
	hash := sha256.Sum256([]byte(token))
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return err
	}
	id := hex.EncodeToString(idBytes)
	now := time.Now().Unix()
	var storedSID, storedSub any
	if idpSID != "" {
		storedSID = idpSID
	}
	if idpSub != "" {
		storedSub = idpSub
	}
	var storedRefresh any
	if encryptedRefreshToken != "" {
		storedRefresh = encryptedRefreshToken
	}
	_, err := s.dbHandles().serverWrite.ExecContext(ctx, `INSERT INTO admin_sessions (id, token_hash, admin_id, source, auth_method, ip_address, user_agent, expires_at, last_active, idp_sid, idp_sub, idp_refresh_token, idp_refresh_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, id, hex.EncodeToString(hash[:]), admin.ID, source, method, ipAddress, userAgent, now+30*24*60*60, now, storedSID, storedSub, storedRefresh, now)
	return err
}

type AdminSessionIdentity struct {
	Source     string
	IDPSID     string
	IDPSub     string
	AuthMethod string
	CreatedAt  int64
}

type AdminOIDCRefreshState struct {
	Source           string
	EncryptedToken   string
	RefreshedAt      int64
	RefreshLockUntil int64
}

func (s *Store) AdminOIDCRefreshState(ctx context.Context, token string) (AdminOIDCRefreshState, error) {
	if token == "" {
		return AdminOIDCRefreshState{}, sql.ErrNoRows
	}
	hash := sha256.Sum256([]byte(token))
	var state AdminOIDCRefreshState
	var encrypted sql.NullString
	var refreshedAt, lockUntil sql.NullInt64
	err := s.queryRowForQuery(ctx, s.dbHandles().serverRead, `SELECT source, idp_refresh_token, idp_refresh_at, idp_refresh_lock_until FROM admin_sessions WHERE token_hash = ? AND expires_at > ?`, hex.EncodeToString(hash[:]), time.Now().UTC().Unix()).Scan(&state.Source, &encrypted, &refreshedAt, &lockUntil)
	if encrypted.Valid {
		state.EncryptedToken = encrypted.String
	}
	if refreshedAt.Valid {
		state.RefreshedAt = refreshedAt.Int64
	}
	if lockUntil.Valid {
		state.RefreshLockUntil = lockUntil.Int64
	}
	return state, err
}

func (s *Store) ClaimAdminOIDCRefresh(ctx context.Context, token string, now, dueBefore, lockUntil int64) (bool, error) {
	if token == "" || lockUntil <= now {
		return false, errors.New("invalid OIDC refresh lease")
	}
	hash := sha256.Sum256([]byte(token))
	result, err := s.dbHandles().serverWrite.ExecContext(ctx, `UPDATE admin_sessions SET idp_refresh_lock_until = ? WHERE token_hash = ? AND source LIKE 'oidc:%' AND expires_at > ? AND COALESCE(idp_refresh_at, 0) <= ? AND COALESCE(idp_refresh_lock_until, 0) <= ?`, lockUntil, hex.EncodeToString(hash[:]), now, dueBefore, now)
	if err != nil {
		return false, err
	}
	changed, err := result.RowsAffected()
	return changed == 1, err
}

func (s *Store) UpdateAdminOIDCRefresh(ctx context.Context, token, encryptedRefreshToken string, refreshedAt int64) error {
	hash := sha256.Sum256([]byte(token))
	result, err := s.dbHandles().serverWrite.ExecContext(ctx, `UPDATE admin_sessions SET idp_refresh_token = ?, idp_refresh_at = ?, idp_refresh_lock_until = NULL WHERE token_hash = ? AND source LIKE 'oidc:%' AND expires_at > ?`, encryptedRefreshToken, refreshedAt, hex.EncodeToString(hash[:]), refreshedAt)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) AdminSessionIdentity(ctx context.Context, token string) (AdminSessionIdentity, error) {
	if token == "" {
		return AdminSessionIdentity{}, sql.ErrNoRows
	}
	hash := sha256.Sum256([]byte(token))
	var result AdminSessionIdentity
	var sid, sub sql.NullString
	err := s.queryRowForQuery(ctx, s.dbHandles().serverRead, `SELECT source, idp_sid, idp_sub, auth_method, created_at FROM admin_sessions WHERE token_hash = ? AND expires_at > ?`, hex.EncodeToString(hash[:]), time.Now().UTC().Unix()).Scan(&result.Source, &sid, &sub, &result.AuthMethod, &result.CreatedAt)
	if sid.Valid {
		result.IDPSID = sid.String
	}
	if sub.Valid {
		result.IDPSub = sub.String
	}
	return result, err
}

func (s *Store) DeleteOIDCSessions(ctx context.Context, source, sid, sub string) (int64, error) {
	if !strings.HasPrefix(source, "oidc:") || (sid == "" && sub == "") {
		return 0, errors.New("OIDC source and session identifier are required")
	}
	query := `DELETE FROM admin_sessions WHERE source = ? AND `
	value := sid
	if sid == "" {
		query += `idp_sub = ?`
		value = sub
	} else {
		query += `idp_sid = ?`
	}
	result, err := s.dbHandles().serverWrite.ExecContext(ctx, query, source, value)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (s *Store) AdminForSession(ctx context.Context, token string) (Admin, error) {
	return s.adminForSession(ctx, token, true)
}

// AdminForSessionReadOnly validates a session without deleting stale rows.
func (s *Store) AdminForSessionReadOnly(ctx context.Context, token string) (Admin, error) {
	return s.adminForSession(ctx, token, false)
}

func (s *Store) adminForSession(ctx context.Context, token string, removeStale bool) (Admin, error) {
	hash := sha256.Sum256([]byte(token))
	var adminID int64
	var lastActive int64
	now := time.Now().Unix()
	err := s.queryRowForQuery(ctx, s.dbHandles().serverRead, `SELECT admin_id, last_active FROM admin_sessions WHERE token_hash = ? AND expires_at > ?`, hex.EncodeToString(hash[:]), now).Scan(&adminID, &lastActive)
	if err != nil {
		return Admin{}, err
	}
	if now-lastActive >= 24*60*60 {
		if removeStale {
			_, _ = s.dbHandles().serverWrite.ExecContext(ctx, `DELETE FROM admin_sessions WHERE token_hash = ?`, hex.EncodeToString(hash[:]))
		}
		return Admin{}, sql.ErrNoRows
	}
	var admin Admin
	err = s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT id, username, role FROM admins WHERE id = ? AND enabled = 1`, adminID).Scan(&admin.ID, &admin.Username, &admin.Role)
	return admin, err
}

func (s *Store) AdminSessionAuthMethod(ctx context.Context, token string) (string, error) {
	hash := sha256.Sum256([]byte(token))
	var method string
	err := s.queryRowForQuery(ctx, s.dbHandles().serverRead, `SELECT auth_method FROM admin_sessions WHERE token_hash = ? AND expires_at > ?`, hex.EncodeToString(hash[:]), time.Now().Unix()).Scan(&method)
	if err != nil {
		return "", fmt.Errorf("read administrator session authentication method: %w", err)
	}
	return method, nil
}

func (s *Store) RevokeOperatorTokenSessions(ctx context.Context) error {
	if _, err := s.dbHandles().serverWrite.ExecContext(ctx, `DELETE FROM admin_sessions WHERE auth_method = 'server_token'`); err != nil {
		return fmt.Errorf("revoke operator-token administrator sessions: %w", err)
	}
	return nil
}

func (s *Store) RevokeSetupToken(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (s *Store) TouchSession(ctx context.Context, token string) error {
	hash := sha256.Sum256([]byte(token))
	_, err := s.dbHandles().serverWrite.ExecContext(ctx, `UPDATE admin_sessions SET last_active = ? WHERE token_hash = ? AND expires_at > ?`, time.Now().Unix(), hex.EncodeToString(hash[:]), time.Now().Unix())
	return err
}

func (s *Store) DeleteSession(ctx context.Context, token string) error {
	hash := sha256.Sum256([]byte(token))
	_, err := s.dbHandles().serverWrite.ExecContext(ctx, `DELETE FROM admin_sessions WHERE token_hash = ?`, hex.EncodeToString(hash[:]))
	return err
}
