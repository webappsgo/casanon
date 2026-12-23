package storage

import (
	"strings"
	"testing"
)

func TestPostgresSQLRewritesRoleTablesAndParameters(t *testing.T) {
	query := `INSERT OR IGNORE INTO admin_preferences (admin_id) SELECT id FROM admins WHERE username = ? COLLATE NOCASE`
	got := postgresSQL(query, "usr_")
	want := `INSERT INTO usr_admin_preferences (admin_id) SELECT id FROM usr_admins WHERE LOWER(username) = LOWER($1) ON CONFLICT DO NOTHING`
	if got != want {
		t.Fatalf("postgresSQL() = %q, want %q", got, want)
	}
}

func TestPostgresSQLKeepsCatalogIndexLookupUnprefixed(t *testing.T) {
	query := `SELECT COUNT(*) FROM pg_catalog.pg_indexes WHERE schemaname = current_schema() AND indexname = ?`
	got := postgresSQL(query, "usr_")
	want := `SELECT COUNT(*) FROM pg_catalog.pg_indexes WHERE schemaname = current_schema() AND indexname = $1`
	if got != want {
		t.Fatalf("postgresSQL() = %q, want %q", got, want)
	}
}

func TestPostgresSQLDoesNotPrefixUpsertUpdateKeyword(t *testing.T) {
	query := `INSERT INTO scheduler_tasks (id, name) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET name = excluded.name`
	got := postgresSQL(query, "srv_")
	want := `INSERT INTO srv_scheduler_tasks (id, name) VALUES ($1, $2) ON CONFLICT(id) DO UPDATE SET name = excluded.name`
	if got != want {
		t.Fatalf("postgresSQL() = %q, want %q", got, want)
	}
}

func TestPostgresSQLDoesNotPrefixJoinAliases(t *testing.T) {
	query := `SELECT a.id FROM admins a JOIN invitations i ON a.id = i.admin_id`
	got := postgresSQL(query, "usr_")
	want := `SELECT a.id FROM usr_admins a JOIN usr_invitations i ON a.id = i.admin_id`
	if got != want {
		t.Fatalf("postgresSQL() = %q, want %q", got, want)
	}
}

func TestPostgresSQLPrefixesIndexTable(t *testing.T) {
	query := `CREATE INDEX IF NOT EXISTS idx_admins_username ON admins (username)`
	got := postgresSQL(query, "usr_")
	want := `CREATE INDEX IF NOT EXISTS usr_idx_admins_username ON usr_admins (username)`
	if got != want {
		t.Fatalf("postgresSQL() = %q, want %q", got, want)
	}
}

func TestPostgresSQLRewritesSQLiteSchema(t *testing.T) {
	query := `CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY AUTOINCREMENT, password BLOB NOT NULL, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')))`
	got := postgresSQL(query, "usr_")
	for _, expected := range []string{"CREATE TABLE IF NOT EXISTS usr_admins", "id BIGSERIAL PRIMARY KEY", "password BYTEA", "DEFAULT (EXTRACT(EPOCH FROM NOW())::BIGINT)"} {
		if !strings.Contains(got, expected) {
			t.Errorf("postgresSQL() = %q, missing %q", got, expected)
		}
	}
}

func TestPostgresInsertIDClassification(t *testing.T) {
	for _, query := range []string{
		`INSERT INTO usr_admins (username) VALUES ($1)`,
		`INSERT INTO usr_scheduler_history (task_id) VALUES ($1)`,
	} {
		if !postgresNeedsGeneratedID(query, "usr_") {
			t.Errorf("postgresNeedsGeneratedID(%q) = false", query)
		}
	}
	if postgresNeedsGeneratedID(`INSERT INTO usr_admin_preferences (admin_id) VALUES ($1)`, "usr_") {
		t.Fatal("non-generated-ID table classified as an generated-ID insert")
	}
}

func TestPostgresDSNBuildsUnixSocketConnection(t *testing.T) {
	options := DatabaseOptions{Driver: "postgres", Host: "unix:///run/postgresql", Name: "app", Username: "appuser", Password: "secret", Port: 5432, SSLMode: "verify-full", SSLCA: "/config/ssl/ca.pem", SSLCert: "/config/ssl/client.pem", SSLKey: "/config/ssl/client-key.pem"}
	dsn, err := options.postgresDSN()
	if err != nil {
		t.Fatalf("postgresDSN() error = %v", err)
	}
	for _, expected := range []string{"host=%2Frun%2Fpostgresql", "dbname=app", "user=appuser", "password=secret", "port=5432", "sslmode=verify-full", "sslrootcert=%2Fconfig%2Fssl%2Fca.pem", "sslcert=%2Fconfig%2Fssl%2Fclient.pem", "sslkey=%2Fconfig%2Fssl%2Fclient-key.pem"} {
		if !strings.Contains(dsn, expected) {
			t.Errorf("postgresDSN() = %q, missing %q", dsn, expected)
		}
	}
}

func TestPostgresURLAppliesConfiguredTLSFiles(t *testing.T) {
	options := DatabaseOptions{URL: "postgres://db.example/app?sslmode=require", SSLMode: "verify-ca", SSLCA: "/config/ca.pem"}
	dsn, err := options.postgresDSN()
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"sslmode=verify-ca", "sslrootcert=%2Fconfig%2Fca.pem"} {
		if !strings.Contains(dsn, expected) {
			t.Errorf("PostgreSQL URL DSN %q does not contain %q", dsn, expected)
		}
	}
}
