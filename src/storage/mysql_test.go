package storage

import (
	"database/sql/driver"
	"reflect"
	"testing"

	"github.com/go-sql-driver/mysql"
)

func TestMySQLSQLDialect(t *testing.T) {
	tests := []struct {
		name, query, want string
	}{
		{
			name:  "prefixes application tables and indexes",
			query: "CREATE TABLE IF NOT EXISTS accounts (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL UNIQUE, groups TEXT, payload BLOB)",
			want:  "CREATE TABLE IF NOT EXISTS srv_accounts (id BIGINT AUTO_INCREMENT PRIMARY KEY, `key` VARCHAR(255) NOT NULL UNIQUE, `groups` TEXT, payload MEDIUMBLOB)",
		},
		{
			name:  "rewrites ignore and collation",
			query: "INSERT OR IGNORE INTO accounts (username) VALUES (?)",
			want:  "INSERT IGNORE INTO srv_accounts (username) VALUES (?)",
		},
		{
			name:  "rewrites case insensitive predicate",
			query: "SELECT id FROM accounts WHERE username = ? COLLATE NOCASE ORDER BY username COLLATE NOCASE",
			want:  "SELECT id FROM srv_accounts WHERE LOWER(username) = LOWER(?) ORDER BY LOWER(username)",
		},
		{
			name:  "prefixes indexes and removes unsupported guard",
			query: "CREATE INDEX IF NOT EXISTS idx_accounts_user ON accounts(username)",
			want:  "CREATE INDEX srv_idx_accounts_user ON srv_accounts(username)",
		},
		{
			name:  "converts SQLite epoch expression",
			query: "UPDATE accounts SET updated_at = strftime('%s', 'now')",
			want:  "UPDATE srv_accounts SET updated_at = UNIX_TIMESTAMP()",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := mysqlSQL(test.query, "srv_"); got != test.want {
				t.Errorf("mysqlSQL() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestMySQLConditionalUpsertDuplicatesConditionArguments(t *testing.T) {
	query := "INSERT INTO origins (host, last_seen) VALUES (?, ?) ON CONFLICT (host) DO UPDATE SET last_seen = excluded.last_seen WHERE ? > origins.last_seen"
	args := []driver.NamedValue{
		{Ordinal: 1, Value: "example.com"},
		{Ordinal: 2, Value: int64(10)},
		{Ordinal: 3, Value: int64(10)},
	}
	wantQuery := "INSERT INTO origins (host, last_seen) VALUES (?, ?) ON DUPLICATE KEY UPDATE last_seen = IF((? > origins.last_seen), VALUES(last_seen), last_seen)"
	wantArgs := []driver.NamedValue{
		{Ordinal: 1, Value: "example.com"},
		{Ordinal: 2, Value: int64(10)},
		{Ordinal: 3, Value: int64(10)},
	}
	gotQuery, gotArgs, err := mysqlRewrite(query, "", args)
	if err != nil {
		t.Fatalf("mysqlRewrite() error = %v", err)
	}
	if gotQuery != wantQuery {
		t.Errorf("query = %q, want %q", gotQuery, wantQuery)
	}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Errorf("arguments = %#v, want %#v", gotArgs, wantArgs)
	}
}

func TestMySQLTLSModes(t *testing.T) {
	tests := []struct {
		mode, param string
		insecure    bool
	}{
		{mode: "disable", param: "false"},
		{mode: "prefer", param: "preferred"},
		{mode: "require", insecure: true},
		{mode: "verify-full"},
	}
	for _, test := range tests {
		t.Run(test.mode, func(t *testing.T) {
			config := mysql.NewConfig()
			if err := configureMySQLTLS(config, test.mode, "", "", ""); err != nil {
				t.Fatalf("configureMySQLTLS() error = %v", err)
			}
			if got := config.Params["tls"]; got != test.param {
				t.Errorf("tls param = %q, want %q", got, test.param)
			}
			if got := config.TLS != nil && config.TLS.InsecureSkipVerify; got != test.insecure {
				t.Errorf("InsecureSkipVerify = %t, want %t", got, test.insecure)
			}
		})
	}
}

func TestMySQLTLSRejectsIncompleteClientCertificate(t *testing.T) {
	if err := configureMySQLTLS(mysql.NewConfig(), "", "", "client.pem", ""); err == nil {
		t.Fatal("configureMySQLTLS() accepted a client certificate without a key")
	}
}

func TestMySQLURLConfig(t *testing.T) {
	config := mysql.NewConfig()
	if err := mysqlURLConfig(config, "mariadb://app:secret@db.example:3307/casanon?timeout=5s&ssl=optional"); err != nil {
		t.Fatalf("mysqlURLConfig() error = %v", err)
	}
	if config.User != "app" || config.Passwd != "secret" || config.DBName != "casanon" || config.Addr != "db.example:3307" {
		t.Errorf("unexpected parsed connection settings: user=%q database=%q address=%q", config.User, config.DBName, config.Addr)
	}
	if config.Params["tls"] != "preferred" || config.Params["timeout"] != "5s" {
		t.Errorf("unexpected driver params: %#v", config.Params)
	}
}

func TestMySQLUnixSocketConfig(t *testing.T) {
	config, err := mysqlConfig(DatabaseOptions{
		Host:     "unix:///run/mysqld/mysqld.sock",
		Name:     "casanon",
		Username: "app",
	})
	if err != nil {
		t.Fatalf("mysqlConfig() error = %v", err)
	}
	if config.Net != "unix" || config.Addr != "/run/mysqld/mysqld.sock" {
		t.Errorf("network = %q, address = %q", config.Net, config.Addr)
	}
}
