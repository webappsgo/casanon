package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
)

var sqliteRestoreIdentifier = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// SeedRemoteFromSQLite copies a restored local SQLite pair into an empty remote
// database. Existing application rows always win over the source.
func (s *Store) SeedRemoteFromSQLite(ctx context.Context, serverPath, usersPath string) error {
	if s == nil || !s.remote {
		return errors.New("SQLite restore seeding requires a remote database")
	}
	if strings.TrimSpace(serverPath) == "" || strings.TrimSpace(usersPath) == "" {
		return errors.New("both restored SQLite database paths are required")
	}
	for _, path := range []string{serverPath, usersPath} {
		info, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("inspect restored SQLite database: %w", err)
		}
		if !info.Mode().IsRegular() {
			return errors.New("restored SQLite database is not a regular file")
		}
	}
	populated, err := s.remoteHasApplicationRows(ctx)
	if err != nil {
		return err
	}
	if populated {
		return nil
	}
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin %s restore seeding: %w", s.driver, err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, source := range []struct {
		path   string
		prefix string
	}{{serverPath, "srv_"}, {usersPath, "usr_"}} {
		if err := copySQLiteTables(ctx, tx, source.path, source.prefix, s.driver); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit %s restore seeding: %w", s.driver, err)
	}
	return nil
}

func (s *Store) remoteHasApplicationRows(ctx context.Context) (bool, error) {
	var query string
	switch s.driver {
	case "postgres":
		query = `SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_type = 'BASE TABLE' AND substring(table_name from 1 for 4) IN ('srv_', 'usr_') AND table_name <> 'srv_app_secrets'`
	case "mysql":
		query = `SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() AND table_type = 'BASE TABLE' AND (left(table_name, 4) = 'srv_' OR left(table_name, 4) = 'usr_') AND table_name <> 'srv_app_secrets'`
	case "mssql":
		query = `SELECT name FROM sys.tables WHERE (left(name, 4) = 'srv_' OR left(name, 4) = 'usr_') AND name <> 'srv_app_secrets'`
	case "libsql":
		query = `SELECT name FROM sqlite_master WHERE type = 'table' AND (substr(name, 1, 4) = 'srv_' OR substr(name, 1, 4) = 'usr_') AND name <> 'srv_app_secrets'`
	default:
		return false, fmt.Errorf("unsupported remote database driver %q", s.driver)
	}
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().serverRead, query)
	if err != nil {
		return false, fmt.Errorf("list %s application tables for restore: %w", s.driver, err)
	}
	tables := make([]string, 0)
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			_ = rows.Close()
			return false, err
		}
		if !sqliteRestoreIdentifier.MatchString(table) {
			_ = rows.Close()
			return false, fmt.Errorf("%s returned an invalid application table name", s.driver)
		}
		tables = append(tables, table)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return false, err
	}
	if err := rows.Close(); err != nil {
		return false, err
	}
	for _, table := range tables {
		var one int
		query := `SELECT 1 FROM ` + table
		err := s.queryRowForQuery(ctx, s.dbHandles().serverRead, query).Scan(&one)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, fmt.Errorf("check %s table %s before restore: %w", s.driver, table, err)
		}
		if err == nil {
			return true, nil
		}
	}
	return false, nil
}

func copySQLiteTables(ctx context.Context, destination *sql.Tx, path, prefix, driverName string) error {
	dsn := (&url.URL{Scheme: "file", Path: path}).String() + "?mode=ro"
	source, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("open restored SQLite database: %w", err)
	}
	defer func() { _ = source.Close() }()
	rows, err := source.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return fmt.Errorf("list restored SQLite tables: %w", err)
	}
	tables := make([]string, 0)
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			_ = rows.Close()
			return err
		}
		if !sqliteRestoreIdentifier.MatchString(table) {
			_ = rows.Close()
			return errors.New("restored SQLite database contains an invalid table name")
		}
		tables = append(tables, table)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, table := range tables {
		if err := copySQLiteTable(ctx, source, destination, prefix, table, driverName); err != nil {
			return err
		}
	}
	return nil
}

func copySQLiteTable(ctx context.Context, source *sql.DB, destination *sql.Tx, prefix, table, driverName string) error {
	if prefix == "srv_" && table == "app_secrets" {
		return nil
	}
	rows, err := source.QueryContext(ctx, `SELECT * FROM "`+table+`"`)
	if err != nil {
		return fmt.Errorf("read restored SQLite table %s: %w", table, err)
	}
	columns, err := rows.Columns()
	if err != nil {
		_ = rows.Close()
		return err
	}
	if len(columns) == 0 {
		_ = rows.Close()
		return nil
	}
	for _, column := range columns {
		if !sqliteRestoreIdentifier.MatchString(column) {
			_ = rows.Close()
			return errors.New("restored SQLite database contains an invalid column name")
		}
	}
	placeholders := make([]string, len(columns))
	quotedColumns := make([]string, len(columns))
	for index, column := range columns {
		placeholders[index] = "?"
		quotedColumns[index] = restoreQuoteIdentifier(driverName, column)
	}
	target := restoreQuoteIdentifier(driverName, prefix+table)
	if driverName == "mssql" {
		target = "dbo." + target
	}
	query := `INSERT INTO ` + target + ` (` + strings.Join(quotedColumns, ", ") + `) VALUES (` + strings.Join(placeholders, ", ") + `)`
	identityInsert := driverName == "mssql" && strings.EqualFold(columns[0], "id")
	if identityInsert {
		if _, err := destination.ExecContext(ctx, "SET IDENTITY_INSERT dbo.["+prefix+table+"] ON"); err != nil {
			_ = rows.Close()
			return fmt.Errorf("enable SQL Server identity import for %s: %w", prefix+table, err)
		}
		defer func() {
			_, _ = destination.ExecContext(context.Background(), "SET IDENTITY_INSERT dbo.["+prefix+table+"] OFF")
		}()
	}
	values := make([]any, len(columns))
	destinations := make([]any, len(columns))
	for index := range values {
		destinations[index] = &values[index]
	}
	for rows.Next() {
		if err := rows.Scan(destinations...); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan restored SQLite table %s: %w", table, err)
		}
		if _, err := destination.ExecContext(ctx, query, values...); err != nil {
			_ = rows.Close()
			return fmt.Errorf("copy restored SQLite table %s: %w", table, err)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if driverName == "postgres" && strings.EqualFold(columns[0], "id") {
		var sequence sql.NullString
		if err := destination.QueryRowContext(ctx, `SELECT pg_get_serial_sequence(?, 'id')`, prefix+table).Scan(&sequence); err != nil {
			return fmt.Errorf("read PostgreSQL sequence for %s: %w", prefix+table, err)
		}
		if sequence.Valid {
			query := `SELECT setval(?, COALESCE(MAX(id), 1), MAX(id) IS NOT NULL) FROM "` + prefix + table + `"`
			if _, err := destination.ExecContext(ctx, query, sequence.String); err != nil {
				return fmt.Errorf("advance PostgreSQL sequence for %s: %w", prefix+table, err)
			}
		}
	}
	return nil
}

func restoreQuoteIdentifier(driverName, identifier string) string {
	switch driverName {
	case "mysql":
		return "`" + identifier + "`"
	case "mssql":
		return "[" + identifier + "]"
	default:
		return `"` + identifier + `"`
	}
}
