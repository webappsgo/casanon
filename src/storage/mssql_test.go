package storage

import (
	"strings"
	"testing"
)

func TestMSSQLDSNAcceptsURLAndADOForms(t *testing.T) {
	tests := []struct {
		name    string
		options DatabaseOptions
		want    []string
	}{
		{
			name:    "separate settings",
			options: DatabaseOptions{Host: "db.example", Port: 1444, Name: "app", Username: "user", Password: "p@ss"},
			want:    []string{"sqlserver://user:p%40ss@db.example:1444", "database=app"},
		},
		{
			name:    "mssql URL alias",
			options: DatabaseOptions{URL: "mssql://user:pass@db.example/app?encrypt=true"},
			want:    []string{"sqlserver://user:pass@db.example/app", "encrypt=true"},
		},
		{
			name:    "ADO.NET string",
			options: DatabaseOptions{URL: "Server=db.example,1433;Database=app;User Id=user;Password={p;ass};Encrypt=True"},
			want:    []string{"Server=db.example,1433", "Database=app", "Password={p;ass}"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := test.options.mssqlDSN()
			if err != nil {
				t.Fatalf("mssqlDSN() error = %v", err)
			}
			for _, expected := range test.want {
				if !strings.Contains(got, expected) {
					t.Errorf("mssqlDSN() = %q, want it to contain %q", got, expected)
				}
			}
		})
	}
}

func TestMSSQLDSNRejectsUnsupportedInputs(t *testing.T) {
	tests := []DatabaseOptions{
		{URL: "jdbc:sqlserver://db.example/app"},
		{URL: "Server=;Database=app;User Id=user"},
		{Host: "unix:///run/sqlserver.sock", Name: "app", Username: "user"},
		{Host: "db.example", Name: "", Username: "user"},
	}
	for _, options := range tests {
		if _, err := options.mssqlDSN(); err == nil {
			t.Errorf("mssqlDSN(%+v) unexpectedly succeeded", options)
		}
	}
}

func TestMSSQLTLSModes(t *testing.T) {
	tests := []struct {
		mode string
		want []string
	}{
		{"disable", []string{"encrypt=disable"}},
		{"require", []string{"encrypt=true", "trustservercertificate=true"}},
		{"verify-full", []string{"encrypt=true", "trustservercertificate=false"}},
	}
	for _, test := range tests {
		t.Run(test.mode, func(t *testing.T) {
			options := DatabaseOptions{URL: "sqlserver://db.example/app", SSLMode: test.mode}
			got, err := options.mssqlDSN()
			if err != nil {
				t.Fatal(err)
			}
			for _, expected := range test.want {
				if !strings.Contains(got, expected) {
					t.Errorf("DSN %q does not contain %q", got, expected)
				}
			}
		})
	}
}

func TestMSSQLSQLRewritesSchemaAndQueries(t *testing.T) {
	query := `CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE);` +
		` SELECT id FROM admins WHERE username = ? COLLATE NOCASE ORDER BY id LIMIT ? OFFSET ?`
	got := mssqlSQL(query, "srv_")
	for _, expected := range []string{
		"IF OBJECT_ID(N'dbo.[srv_admins]', N'U') IS NULL CREATE TABLE dbo.[srv_admins]",
		"BIGINT IDENTITY(1,1) PRIMARY KEY",
		"username NVARCHAR(255) UNIQUE",
		"LOWER(username) = LOWER(@p1)",
		"OFFSET @p3 ROWS FETCH NEXT @p2 ROWS ONLY",
	} {
		if !strings.Contains(got, expected) {
			t.Errorf("rewritten SQL %q does not contain %q", got, expected)
		}
	}
}

func TestMSSQLSQLGuardsAlterAndIndex(t *testing.T) {
	alter := mssqlSQL("ALTER TABLE admins ADD COLUMN IF NOT EXISTS display_name TEXT", "srv_")
	if !strings.Contains(alter, "IF COL_LENGTH(N'dbo.[srv_admins]', N'display_name') IS NULL ALTER TABLE dbo.[srv_admins] ADD [display_name] NVARCHAR(MAX)") {
		t.Errorf("guarded ALTER = %q", alter)
	}
	index := mssqlSQL("CREATE INDEX IF NOT EXISTS idx_admins_username ON admins (username)", "srv_")
	for _, expected := range []string{"sys.indexes", "[srv_idx_admins_username]", "dbo.[srv_admins]"} {
		if !strings.Contains(index, expected) {
			t.Errorf("guarded index %q does not contain %q", index, expected)
		}
	}
}

func TestMSSQLSQLUsesBoundedTypesForIndexedTextColumns(t *testing.T) {
	query := mssqlSQL(`CREATE TABLE IF NOT EXISTS tokens (id INTEGER PRIMARY KEY AUTOINCREMENT, owner_type TEXT NOT NULL, name TEXT NOT NULL, token_hash TEXT NOT NULL)`, "usr_")
	for _, expected := range []string{"owner_type NVARCHAR(255)", "name NVARCHAR(255)", "token_hash NVARCHAR(255)"} {
		if !strings.Contains(query, expected) {
			t.Errorf("rewritten token schema %q does not contain %q", query, expected)
		}
	}
	query = mssqlSQL("ALTER TABLE app_secrets ADD COLUMN name TEXT", "srv_")
	if !strings.Contains(query, "ADD name NVARCHAR(255)") {
		t.Errorf("rewritten app secret migration %q does not bound the indexed name column", query)
	}
}

func TestMSSQLSQLMapsIgnoreAndGeneratedID(t *testing.T) {
	query := mssqlSQL("INSERT OR IGNORE INTO admins (username) VALUES (?)", "srv_")
	query = mssqlGeneratedIDQuery(query)
	if !strings.Contains(query, "BEGIN TRY INSERT INTO dbo.[srv_admins] (username) OUTPUT INSERTED.id VALUES (@p1)") {
		t.Errorf("generated ID query = %q", query)
	}
	if !strings.Contains(query, "ERROR_NUMBER() NOT IN (2601, 2627)") {
		t.Errorf("ignore query = %q", query)
	}
	if !mssqlNeedsGeneratedID("INSERT INTO dbo.[srv_admins] (username) VALUES (@p1)", "srv_") {
		t.Error("expected generated ID handling for admins")
	}
}

func TestMSSQLSQLDoesNotRewriteQuestionMarkInString(t *testing.T) {
	got := mssqlSQL(`SELECT '?' AS literal, name FROM admins WHERE id = ?`, "usr_")
	if !strings.Contains(got, `SELECT '?' AS literal`) || !strings.Contains(got, "id = @p1") {
		t.Errorf("parameter rewrite = %q", got)
	}
}
