package storage

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"strings"
	"testing"
)

func TestValidateLibSQLURLAcceptsRemoteTLSAndPrivateHTTP(t *testing.T) {
	for _, value := range []string{
		"libsql://db.example.test",
		"https://db.example.test/v2",
		"http://127.0.0.1:8080",
		"http://10.2.3.4:8080",
		"http://[fd00::1]:8080",
	} {
		t.Run(value, func(t *testing.T) {
			got, err := validateLibSQLURLWithLookup(value, func(context.Context, string) ([]net.IPAddr, error) {
				return nil, errors.New("unexpected DNS lookup")
			})
			if err != nil {
				t.Fatalf("validateLibSQLURLWithLookup(%q) error = %v", value, err)
			}
			if got != value {
				t.Fatalf("validateLibSQLURLWithLookup(%q) = %q", value, got)
			}
		})
	}
}

func TestValidateLibSQLURLRejectsCredentialAndUnsupportedParameters(t *testing.T) {
	for _, value := range []string{
		"",
		"file:local.db",
		"ws://db.example.test",
		"https:///missing-host",
		"https://user:password@db.example.test",
		"https://db.example.test/#fragment",
		"libsql://db.example.test?authToken=private-token",
		"libsql://db.example.test?auth_token=private-token",
		"libsql://db.example.test?jwt=private-token",
		"libsql://db.example.test?tls=false",
		"https://db.example.test?option=value",
	} {
		t.Run(value, func(t *testing.T) {
			_, err := validateLibSQLURLWithLookup(value, func(context.Context, string) ([]net.IPAddr, error) {
				return nil, errors.New("unexpected DNS lookup")
			})
			if err == nil {
				t.Fatalf("validateLibSQLURLWithLookup(%q) unexpectedly succeeded", value)
			}
			if strings.Contains(err.Error(), "private-token") || strings.Contains(err.Error(), "password") {
				t.Fatalf("validation error exposed credential-shaped URL data: %v", err)
			}
		})
	}
}

func TestValidateLibSQLHTTPRequiresEveryResolvedAddressToBePrivate(t *testing.T) {
	privateLookup := func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("192.168.1.2")}, {IP: net.ParseIP("fd12::2")}}, nil
	}
	if _, err := validateLibSQLURLWithLookup("http://database.internal", privateLookup); err != nil {
		t.Fatalf("private DNS answers were rejected: %v", err)
	}
	publicLookup := func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("192.168.1.2")}, {IP: net.ParseIP("203.0.113.10")}}, nil
	}
	if _, err := validateLibSQLURLWithLookup("http://database.internal", publicLookup); err == nil {
		t.Fatal("mixed private and public DNS answers were accepted")
	}
	if _, err := validateLibSQLURLWithLookup("http://203.0.113.10", privateLookup); err == nil {
		t.Fatal("public HTTP IP was accepted")
	}
	if _, err := validateLibSQLURLWithLookup("http://database.internal", func(context.Context, string) ([]net.IPAddr, error) {
		return nil, errors.New("lookup failure")
	}); err == nil {
		t.Fatal("unresolved HTTP hostname was accepted")
	}
}

func TestPrivateLibSQLIPUsesDocumentedRanges(t *testing.T) {
	for _, value := range []string{"10.1.2.3", "127.0.0.1", "172.16.0.1", "172.31.255.254", "192.168.1.1", "::1", "fc00::1", "fdff::1"} {
		if !privateLibSQLIP(net.ParseIP(value)) {
			t.Errorf("privateLibSQLIP(%q) = false", value)
		}
	}
	for _, value := range []string{"8.8.8.8", "172.32.0.1", "169.254.1.1", "fe80::1", "2001:db8::1"} {
		if privateLibSQLIP(net.ParseIP(value)) {
			t.Errorf("privateLibSQLIP(%q) = true", value)
		}
	}
	if privateLibSQLIP(nil) {
		t.Fatal("privateLibSQLIP(nil) = true")
	}
}

func TestLibSQLConnectorUsesSeparateTokenWithoutConnecting(t *testing.T) {
	connector, err := newLibSQLConnector(DatabaseOptions{
		URL:   "libsql://db.example.test",
		Token: "private-token",
	}, "srv_")
	if err != nil {
		t.Fatalf("newLibSQLConnector() error = %v", err)
	}
	if _, ok := connector.(libSQLConnector); !ok {
		t.Fatalf("connector type = %T, want libSQLConnector", connector)
	}
}

func TestOpenLibSQLPairCreatesIndependentHandlesWithoutConnecting(t *testing.T) {
	readDB, writeDB, err := openLibSQLPair(DatabaseOptions{URL: "https://db.example.test"}, "usr_")
	if err != nil {
		t.Fatalf("openLibSQLPair() error = %v", err)
	}
	if readDB == writeDB {
		t.Fatal("read and write handles share a *sql.DB")
	}
	if err := readDB.Close(); err != nil {
		t.Errorf("close read handle: %v", err)
	}
	if err := writeDB.Close(); err != nil {
		t.Errorf("close write handle: %v", err)
	}
}

func TestLibSQLSQLPrefixesTablesAndIndexesWithoutChangingSQLiteSyntax(t *testing.T) {
	query := `CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT); INSERT OR IGNORE INTO users (name) VALUES (?); CREATE INDEX IF NOT EXISTS idx_users_name ON users (name); SELECT u.id FROM users u JOIN admins a ON u.id = a.id WHERE u.name = ?`
	got := libSQLSQL(query, "usr_")
	want := `CREATE TABLE IF NOT EXISTS usr_users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT); INSERT OR IGNORE INTO usr_users (name) VALUES (?); CREATE INDEX IF NOT EXISTS usr_idx_users_name ON usr_users (name); SELECT u.id FROM usr_users u JOIN usr_admins a ON u.id = a.id WHERE u.name = ?`
	if got != want {
		t.Fatalf("libSQLSQL() = %q, want %q", got, want)
	}
}

func TestLibSQLPremigrationSnapshotNamesAndRewrite(t *testing.T) {
	for _, test := range []struct {
		name  string
		valid bool
	}{
		{name: "srv_admin_sessions_premigration_20261220T031500Z", valid: true},
		{name: "admin_sessions_premigration_20261220T031500Z", valid: true},
		{name: "srv_admin_sessions_premigration_20260230T031500Z"},
		{name: "srv_admin_sessions_premigration_20261220T031500Z_extra"},
		{name: "srv_admin_sessions_20261220T031500Z"},
	} {
		if _, valid := libSQLPremigrationTableTimestamp(test.name); valid != test.valid {
			t.Errorf("libSQLPremigrationTableTimestamp(%q) validity = %v, want %v", test.name, valid, test.valid)
		}
	}
	for query, want := range map[string]string{
		`CREATE TABLE srv_admin_sessions_premigration_20261220T031500Z AS SELECT * FROM admin_sessions`: `CREATE TABLE srv_admin_sessions_premigration_20261220T031500Z AS SELECT * FROM srv_admin_sessions`,
		`ALTER TABLE admin_sessions RENAME TO srv_admin_sessions_legacy_auth`:                           `ALTER TABLE srv_admin_sessions RENAME TO srv_admin_sessions_legacy_auth`,
		`DROP TABLE srv_admin_sessions_legacy_auth`:                                                     `DROP TABLE srv_admin_sessions_legacy_auth`,
	} {
		if got := libSQLSQL(query, "srv_"); got != want {
			t.Errorf("libSQLSQL(%q) = %q, want %q", query, got, want)
		}
	}
}

func TestLibSQLMetadataAndAdditiveMigrationUseSQLiteSchema(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`CREATE TABLE srv_accounts (id INTEGER PRIMARY KEY, username TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	columns, err := libSQLTableColumnNames(context.Background(), db, "srv_accounts")
	if err != nil || !columns["id"] || !columns["username"] {
		t.Fatal("libSQL column metadata did not return the existing schema")
	}
	statement := `CREATE TABLE IF NOT EXISTS accounts (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, email TEXT)`
	if err := ensureRemoteTableColumns(context.Background(), "libsql", db, statement, "srv_"); err != nil {
		t.Fatalf("ensureRemoteTableColumns() error = %v", err)
	}
	columns, err = libSQLTableColumnNames(context.Background(), db, "srv_accounts")
	if err != nil || !columns["email"] {
		t.Fatal("libSQL additive migration did not add the missing column")
	}
}
