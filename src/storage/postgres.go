package storage

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
)

type postgresDriver struct {
	base   driver.Driver
	prefix string
}

type postgresConn struct {
	driver.Conn
	prefix string
}

type postgresResult struct {
	rows  int64
	id    int64
	hasID bool
}

var registerPostgresDrivers sync.Once
var postgresInsert = regexp.MustCompile(`(?is)^\s*INSERT\s+INTO\b`)
var postgresAutoIDTable = regexp.MustCompile(`(?is)^\s*INSERT\s+INTO\s+([a-z_][a-z0-9_]*)\b`)
var postgresIgnoreInsert = regexp.MustCompile(`(?i)\bINSERT\s+OR\s+IGNORE\s+INTO\b`)
var postgresCreateTable = regexp.MustCompile(`(?is)^\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-z_][a-z0-9_]*)\s*\(`)
var postgresFirstIdentifier = regexp.MustCompile(`^\s*([a-z_][a-z0-9_]*)\s+(.+)$`)
var postgresNativeConnection = regexp.MustCompile(`(?i)(^|\s)(host|hostaddr|dbname|user)\s*=`)
var postgresTableName = regexp.MustCompile(`(?i)\b(CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?|ALTER\s+TABLE\s+|DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?|INSERT\s+INTO\s+|DELETE\s+FROM\s+|FROM\s+|JOIN\s+|REFERENCES\s+)([a-z_][a-z0-9_]*)`)
var postgresUpdateTable = regexp.MustCompile(`(?i)^\s*(UPDATE\s+)([a-z_][a-z0-9_]*)`)
var postgresIndexTable = regexp.MustCompile(`(?i)\b(CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?[a-z_][a-z0-9_]*\s+ON\s+)([a-z_][a-z0-9_]*)`)
var postgresIndexName = regexp.MustCompile(`(?i)\b(CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?)(idx_[a-z0-9_]+)`)
var postgresNoCase = regexp.MustCompile(`(?i)\b([a-z_][a-z0-9_.]*)\s*=\s*(\$[0-9]+)\s+COLLATE\s+NOCASE\b`)
var postgresNoCaseSort = regexp.MustCompile(`(?i)\b([a-z_][a-z0-9_.]*)\s+COLLATE\s+NOCASE\b`)
var postgresAutoIDTables = map[string]struct{}{
	"admins": {}, "tokens": {}, "totp_secrets": {}, "invites": {}, "scheduler_history": {},
}

type DatabaseOptions struct {
	Driver            string
	URL               string
	Host              string
	Port              int64
	Name              string
	Username          string
	Password          string
	Token             string
	SSLMode           string
	SSLCA             string
	SSLCert           string
	SSLKey            string
	EncryptionKey     []byte
	CachePath         string
	CacheSyncInterval time.Duration
	CacheMaxAge       time.Duration
	BackupDir         string
}

func (options DatabaseOptions) postgresDSN() (string, error) {
	if strings.TrimSpace(options.URL) != "" {
		if !strings.Contains(options.URL, "://") && postgresNativeConnection.MatchString(options.URL) {
			return postgresNativeDSNWithTLS(options.URL, options), nil
		}
		parsed, err := url.Parse(options.URL)
		if err != nil || parsed.Scheme != "postgres" && parsed.Scheme != "postgresql" {
			return "", errors.New("PostgreSQL URL must use postgres or postgresql scheme")
		}
		query := parsed.Query()
		for key, value := range map[string]string{
			"sslmode": options.SSLMode, "sslrootcert": options.SSLCA,
			"sslcert": options.SSLCert, "sslkey": options.SSLKey,
		} {
			if value != "" {
				query.Set(key, value)
			}
		}
		parsed.RawQuery = query.Encode()
		return parsed.String(), nil
	}
	if strings.TrimSpace(options.Host) == "" || strings.TrimSpace(options.Name) == "" || strings.TrimSpace(options.Username) == "" {
		return "", errors.New("PostgreSQL host, database name, and user are required")
	}
	values := url.Values{}
	host := strings.TrimPrefix(options.Host, "unix://")
	values.Set("host", host)
	values.Set("dbname", options.Name)
	values.Set("user", options.Username)
	values.Set("password", options.Password)
	if options.Port > 0 {
		values.Set("port", strconv.FormatInt(options.Port, 10))
	}
	if options.SSLMode != "" {
		values.Set("sslmode", options.SSLMode)
	}
	if options.SSLCA != "" {
		values.Set("sslrootcert", options.SSLCA)
	}
	if options.SSLCert != "" {
		values.Set("sslcert", options.SSLCert)
	}
	if options.SSLKey != "" {
		values.Set("sslkey", options.SSLKey)
	}
	return "postgres:///?" + values.Encode(), nil
}

func postgresNativeDSNWithTLS(dsn string, options DatabaseOptions) string {
	for _, setting := range []struct{ key, value string }{
		{"sslmode", options.SSLMode}, {"sslrootcert", options.SSLCA},
		{"sslcert", options.SSLCert}, {"sslkey", options.SSLKey},
	} {
		if setting.value == "" {
			continue
		}
		escaped := strings.NewReplacer("\\", "\\\\", "'", "\\'").Replace(setting.value)
		dsn += " " + setting.key + "='" + escaped + "'"
	}
	return dsn
}

func openPostgresPair(dsn, prefix string) (*sql.DB, *sql.DB, error) {
	registerPostgresDrivers.Do(func() {
		sql.Register("casanon-pgx-server", postgresDriver{base: stdlib.GetDefaultDriver(), prefix: "srv_"})
		sql.Register("casanon-pgx-user", postgresDriver{base: stdlib.GetDefaultDriver(), prefix: "usr_"})
	})
	name := "casanon-pgx-server"
	if prefix == "usr_" {
		name = "casanon-pgx-user"
	}
	readDB, err := sql.Open(name, dsn)
	if err != nil {
		return nil, nil, err
	}
	readDB.SetMaxOpenConns(8)
	readDB.SetMaxIdleConns(8)
	writeDB, err := sql.Open(name, dsn)
	if err != nil {
		_ = readDB.Close()
		return nil, nil, err
	}
	writeDB.SetMaxOpenConns(4)
	writeDB.SetMaxIdleConns(4)
	return readDB, writeDB, nil
}

func (d postgresDriver) Open(name string) (driver.Conn, error) {
	connection, err := d.base.Open(name)
	if err != nil {
		return nil, err
	}
	return &postgresConn{Conn: connection, prefix: d.prefix}, nil
}

func (c *postgresConn) Prepare(query string) (driver.Stmt, error) {
	statement, err := c.Conn.Prepare(postgresSQL(query, c.prefix))
	if err != nil {
		return nil, err
	}
	return statement, nil
}

func (c *postgresConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if connection, ok := c.Conn.(driver.ConnPrepareContext); ok {
		statement, err := connection.PrepareContext(ctx, postgresSQL(query, c.prefix))
		if err != nil {
			return nil, err
		}
		return statement, nil
	}
	return c.Prepare(query)
}

func (c *postgresConn) ExecContext(ctx context.Context, query string, arguments []driver.NamedValue) (driver.Result, error) {
	query = postgresSQL(query, c.prefix)
	if postgresInsert.MatchString(query) && postgresNeedsGeneratedID(query, c.prefix) {
		query = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(query), ";")) + " RETURNING id"
		rows, err := c.query(ctx, query, arguments)
		if err != nil {
			return nil, err
		}
		defer func() { _ = rows.Close() }()
		values := make([]driver.Value, len(rows.Columns()))
		if err := rows.Next(values); err != nil {
			if errors.Is(err, io.EOF) {
				return postgresResult{}, nil
			}
			return nil, err
		}
		id, ok := values[0].(int64)
		if !ok {
			return nil, fmt.Errorf("PostgreSQL generated ID has type %T", values[0])
		}
		return postgresResult{rows: 1, id: id, hasID: true}, nil
	}
	if executor, ok := c.Conn.(driver.ExecerContext); ok {
		return executor.ExecContext(ctx, query, arguments)
	}
	return nil, driver.ErrSkip
}

func (c *postgresConn) QueryContext(ctx context.Context, query string, arguments []driver.NamedValue) (driver.Rows, error) {
	return c.query(ctx, postgresSQL(query, c.prefix), arguments)
}

func (c *postgresConn) query(ctx context.Context, query string, arguments []driver.NamedValue) (driver.Rows, error) {
	if querier, ok := c.Conn.(driver.QueryerContext); ok {
		return querier.QueryContext(ctx, query, arguments)
	}
	return nil, driver.ErrSkip
}

func (r postgresResult) LastInsertId() (int64, error) {
	if !r.hasID {
		return 0, errors.New("PostgreSQL does not expose an inserted ID for this statement")
	}
	return r.id, nil
}

func (r postgresResult) RowsAffected() (int64, error) { return r.rows, nil }

func postgresNeedsGeneratedID(query, prefix string) bool {
	match := postgresAutoIDTable.FindStringSubmatch(query)
	if len(match) != 2 {
		return false
	}
	table := strings.TrimPrefix(strings.ToLower(match[1]), prefix)
	_, ok := postgresAutoIDTables[table]
	return ok
}

func postgresSQL(query, prefix string) string {
	if postgresIgnoreInsert.MatchString(query) {
		query = postgresIgnoreInsert.ReplaceAllString(query, "INSERT INTO")
		query = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(query), ";")) + " ON CONFLICT DO NOTHING"
	}
	query = postgresTableName.ReplaceAllStringFunc(query, func(match string) string {
		parts := postgresTableName.FindStringSubmatch(match)
		if len(parts) != 3 {
			return match
		}
		return parts[1] + postgresPrefixedTable(parts[2], prefix)
	})
	query = postgresUpdateTable.ReplaceAllStringFunc(query, func(match string) string {
		parts := postgresUpdateTable.FindStringSubmatch(match)
		if len(parts) != 3 {
			return match
		}
		return parts[1] + postgresPrefixedTable(parts[2], prefix)
	})
	query = postgresIndexTable.ReplaceAllStringFunc(query, func(match string) string {
		parts := postgresIndexTable.FindStringSubmatch(match)
		if len(parts) != 3 {
			return match
		}
		return parts[1] + postgresPrefixedTable(parts[2], prefix)
	})
	query = postgresIndexName.ReplaceAllString(query, "${1}"+prefix+"${2}")
	query = strings.ReplaceAll(query, "INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY")
	query = strings.ReplaceAll(query, "BLOB", "BYTEA")
	query = strings.ReplaceAll(query, "strftime('%s', 'now')", "EXTRACT(EPOCH FROM NOW())::BIGINT")
	query = rewriteQuestionParameters(query)
	query = postgresNoCase.ReplaceAllString(query, "LOWER($1) = LOWER($2)")
	query = postgresNoCaseSort.ReplaceAllString(query, "LOWER($1)")
	return query
}

func postgresPrefixedTable(name, prefix string) string {
	if strings.EqualFold(name, "information_schema") || strings.EqualFold(name, "pg_catalog") ||
		strings.HasPrefix(strings.ToLower(name), "srv_") || strings.HasPrefix(strings.ToLower(name), "usr_") {
		return name
	}
	return prefix + name
}

func rewriteQuestionParameters(query string) string {
	var out strings.Builder
	quote := byte(0)
	parameter := 1
	for index := 0; index < len(query); index++ {
		current := query[index]
		if quote != 0 {
			out.WriteByte(current)
			if current == quote {
				if index+1 < len(query) && query[index+1] == quote {
					index++
					out.WriteByte(query[index])
				} else {
					quote = 0
				}
			}
			continue
		}
		if current == '\'' || current == '"' {
			quote = current
			out.WriteByte(current)
			continue
		}
		if current == '?' {
			fmt.Fprintf(&out, "$%d", parameter)
			parameter++
			continue
		}
		out.WriteByte(current)
	}
	return out.String()
}

var _ driver.Driver = postgresDriver{}
var _ driver.Conn = (*postgresConn)(nil)
var _ driver.ConnPrepareContext = (*postgresConn)(nil)
var _ driver.ExecerContext = (*postgresConn)(nil)
var _ driver.QueryerContext = (*postgresConn)(nil)
var _ driver.ConnBeginTx = (*postgresConn)(nil)
var _ driver.Pinger = (*postgresConn)(nil)

func (c *postgresConn) BeginTx(ctx context.Context, options driver.TxOptions) (driver.Tx, error) {
	connection, ok := c.Conn.(driver.ConnBeginTx)
	if !ok {
		return nil, errors.New("PostgreSQL driver does not support transaction options")
	}
	return connection.BeginTx(ctx, options)
}

func (c *postgresConn) Ping(ctx context.Context) error {
	connection, ok := c.Conn.(driver.Pinger)
	if !ok {
		return nil
	}
	return connection.Ping(ctx)
}

func postgresTableColumnNames(ctx context.Context, db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ?`, table)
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

func matchingSQLParen(value string, open int) int {
	if open < 0 || open >= len(value) || value[open] != '(' {
		return -1
	}
	depth := 0
	quote := byte(0)
	for index := open; index < len(value); index++ {
		current := value[index]
		if quote != 0 {
			if current == quote {
				if index+1 < len(value) && value[index+1] == quote {
					index++
				} else {
					quote = 0
				}
			}
			continue
		}
		if current == '\'' {
			quote = current
			continue
		}
		if current == '(' {
			depth++
		}
		if current == ')' {
			depth--
			if depth == 0 {
				return index
			}
		}
	}
	return -1
}

func splitSQLDefinitions(value string) []string {
	parts := make([]string, 0, 8)
	start := 0
	depth := 0
	quote := byte(0)
	for index := 0; index < len(value); index++ {
		current := value[index]
		if quote != 0 {
			if current == quote {
				if index+1 < len(value) && value[index+1] == quote {
					index++
				} else {
					quote = 0
				}
			}
			continue
		}
		if current == '\'' {
			quote = current
			continue
		}
		if current == '(' {
			depth++
		} else if current == ')' {
			depth--
		} else if current == ',' && depth == 0 {
			parts = append(parts, strings.TrimSpace(value[start:index]))
			start = index + 1
		}
	}
	return append(parts, strings.TrimSpace(value[start:]))
}
