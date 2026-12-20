package storage

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"

	mssql "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/msdsn"
)

type mssqlPrefixConnector struct {
	inner  driver.Connector
	prefix string
}

type mssqlConn struct {
	driver.Conn
	prefix string
}

type mssqlResult struct {
	rows  int64
	id    int64
	hasID bool
}

var mssqlInsert = regexp.MustCompile(`(?is)\bINSERT\s+INTO\b`)
var mssqlAutoIDTable = regexp.MustCompile(`(?is)\bINSERT\s+INTO\s+(?:dbo\.)?\[?([a-z_][a-z0-9_]*)\]?(?:\s|\()`)
var mssqlInsertColumns = regexp.MustCompile(`(?is)(\bINSERT\s+INTO\s+(?:dbo\.)?\[[a-z_][a-z0-9_]*\]\s*\([^)]*\))`)
var mssqlDefaultInsert = regexp.MustCompile(`(?is)(\bINSERT\s+INTO\s+(?:dbo\.)?\[[a-z_][a-z0-9_]*\])\s+(DEFAULT\s+VALUES\b)`)
var mssqlInsertIgnore = regexp.MustCompile(`(?is)^\s*INSERT\s+OR\s+IGNORE\s+INTO\b`)
var mssqlEmptyServer = regexp.MustCompile(`(?i)(?:^|;)\s*(?:server|data source)\s*=\s*(?:;|$)`)
var mssqlTableReference = regexp.MustCompile(`(?i)\b(CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?|ALTER\s+TABLE\s+|DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?|INSERT\s+INTO\s+|UPDATE\s+|DELETE\s+FROM\s+|FROM\s+|JOIN\s+|REFERENCES\s+)(?:dbo\.)?([a-z_][a-z0-9_]*)`)
var mssqlCreateTableGuard = regexp.MustCompile(`(?is)\bCREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+(dbo\.\[[a-z_][a-z0-9_]*\])`)
var mssqlAlterColumnGuard = regexp.MustCompile(`(?is)\bALTER\s+TABLE\s+(dbo\.\[[a-z_][a-z0-9_]*\])\s+ADD\s+COLUMN\s+IF\s+NOT\s+EXISTS\s+([a-z_][a-z0-9_]*)\s+(.+?)\s*;?\s*$`)
var mssqlAlterColumn = regexp.MustCompile(`(?i)\bALTER\s+TABLE\s+(dbo\.\[[a-z_][a-z0-9_]*\])\s+ADD\s+COLUMN\s+`)
var mssqlCreateIndexGuard = regexp.MustCompile(`(?is)\bCREATE\s+(UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\s+([a-z_][a-z0-9_]*)\s+ON\s+(dbo\.\[[a-z_][a-z0-9_]*\])`)
var mssqlIndexTable = regexp.MustCompile(`(?i)(\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?[a-z_][a-z0-9_]*\s+ON\s+)([a-z_][a-z0-9_]*)`)
var mssqlIndexName = regexp.MustCompile(`(?i)\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?(idx_[a-z0-9_]+)`)
var mssqlLimit = regexp.MustCompile(`(?i)\bLIMIT\s+(-?[0-9]+|@p[0-9]+)(?:\s+OFFSET\s+(-?[0-9]+|@p[0-9]+))?`)
var mssqlNoCase = regexp.MustCompile(`(?i)\b([a-z_][a-z0-9_.]*)\s*=\s*(@p[0-9]+)\s+COLLATE\s+NOCASE\b`)
var mssqlNoCaseSort = regexp.MustCompile(`(?i)\b([a-z_][a-z0-9_.]*)\s+COLLATE\s+NOCASE\b`)
var mssqlIdentifier = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
var mssqlDDLTable = regexp.MustCompile(`(?is)\b(?:CREATE\s+TABLE|ALTER\s+TABLE)\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:dbo\.)?\[?([a-z_][a-z0-9_]*)\]?(?:\s*\(|\s+ADD\b)`)
var mssqlAutoIDTables = map[string]struct{}{
	"admins": {}, "tokens": {}, "totp_secrets": {}, "invites": {}, "scheduler_history": {},
}

var mssqlIndexedTextColumns = map[string]map[string]struct{}{
	"security_allowlist":          {"cidr": {}},
	"app_secrets":                 {"name": {}},
	"app_secret_revocations":      {"name": {}, "node_id": {}},
	"captcha_challenges":          {"id": {}},
	"security_reports":            {"tracking_id": {}, "status": {}, "token_hash": {}},
	"security_thanks":             {"tracking_id": {}},
	"admin_sessions":              {"id": {}, "token_hash": {}},
	"admin_login_fingerprints":    {"kind": {}, "fingerprint": {}},
	"rate_limits":                 {"key": {}},
	"learned_origins":             {"host": {}},
	"scheduler_tasks":             {"id": {}},
	"scheduler_history":           {"task_id": {}},
	"update_check_state":          {"id": {}},
	"sensitive_action_attempts":   {"actor_id": {}},
	"ip_blocks":                   {"network": {}},
	"password_history":            {"account_kind": {}},
	"totp_secrets":                {"user_type": {}},
	"partial_sessions":            {"token_hash": {}},
	"recovery_keys":               {"key_hash": {}, "user_type": {}, "set_id": {}},
	"recovery_acknowledgements":   {"id_hash": {}, "user_type": {}, "credential_kind": {}, "credential_id": {}, "set_id": {}},
	"passkeys":                    {"id": {}, "credential_id": {}, "user_type": {}},
	"webauthn_users":              {"user_type": {}, "rp_id": {}, "user_handle": {}},
	"webauthn_challenges":         {"id": {}},
	"invites":                     {"code_hash": {}, "kind": {}},
	"admins":                      {"username": {}, "email": {}},
	"tokens":                      {"token_hash": {}, "owner_type": {}, "name": {}},
	"admin_notifications":         {"id": {}},
	"oidc_logout_replays":         {"provider": {}, "jti_hash": {}},
}

func (options DatabaseOptions) mssqlDSN() (string, error) {
	if strings.TrimSpace(options.URL) != "" {
		value := strings.TrimSpace(options.URL)
		if !strings.Contains(value, "://") {
			if !strings.Contains(value, "=") {
				return "", errors.New("SQL Server connection string must use sqlserver://, mssql://, or the ADO.NET key-value form")
			}
			if mssqlEmptyServer.MatchString(value) {
				return "", errors.New("SQL Server ADO.NET connection string must include a server")
			}
			parsed, err := msdsn.Parse(value)
			if err != nil || strings.TrimSpace(parsed.Host) == "" {
				return "", errors.New("SQL Server ADO.NET connection string is invalid")
			}
			return value, nil
		}
		parsed, err := url.Parse(value)
		if err != nil || parsed.Hostname() == "" {
			return "", errors.New("SQL Server URL must include a host")
		}
		if parsed.Scheme != "sqlserver" && parsed.Scheme != "mssql" {
			return "", errors.New("SQL Server URL must use sqlserver or mssql scheme")
		}
		parsed.Scheme = "sqlserver"
		if options.Port > 0 && parsed.Port() == "" {
			parsed.Host = net.JoinHostPort(parsed.Hostname(), strconv.FormatInt(options.Port, 10))
		}
		mssqlApplyTLSQuery(parsed, options)
		return parsed.String(), nil
	}
	if strings.TrimSpace(options.Host) == "" || strings.TrimSpace(options.Name) == "" || strings.TrimSpace(options.Username) == "" {
		return "", errors.New("SQL Server host, database name, and user are required")
	}
	if strings.HasPrefix(strings.ToLower(options.Host), "unix://") {
		return "", errors.New("SQL Server does not support Unix socket connections")
	}
	host := options.Host
	if options.Port > 0 {
		host = net.JoinHostPort(strings.Trim(host, "[]"), strconv.FormatInt(options.Port, 10))
	} else if net.ParseIP(strings.Trim(host, "[]")) != nil && strings.Contains(host, ":") {
		host = net.JoinHostPort(strings.Trim(host, "[]"), "1433")
	}
	connection := &url.URL{Scheme: "sqlserver", Host: host, User: url.UserPassword(options.Username, options.Password)}
	query := connection.Query()
	query.Set("database", options.Name)
	connection.RawQuery = query.Encode()
	mssqlApplyTLSQuery(connection, options)
	return connection.String(), nil
}

func mssqlApplyTLSQuery(connection *url.URL, options DatabaseOptions) {
	query := connection.Query()
	mode := strings.ToLower(strings.TrimSpace(options.SSLMode))
	switch mode {
	case "disable":
		query.Set("encrypt", "disable")
		query.Del("trustservercertificate")
	case "require":
		query.Set("encrypt", "true")
		query.Set("trustservercertificate", "true")
	case "verify-ca", "verify-full":
		query.Set("encrypt", "true")
		query.Set("trustservercertificate", "false")
	case "prefer":
		query.Set("encrypt", "optional")
		query.Set("trustservercertificate", "true")
	}
	if options.SSLCA != "" {
		query.Set("certificate", options.SSLCA)
		if mode == "" {
			query.Set("encrypt", "true")
			query.Set("trustservercertificate", "false")
		}
	}
	if options.SSLCert != "" && options.SSLKey != "" && mode == "" {
		query.Set("encrypt", "true")
		query.Set("trustservercertificate", "true")
	}
	connection.RawQuery = query.Encode()
}

func openMSSQLPair(options DatabaseOptions, prefix string) (*sql.DB, *sql.DB, error) {
	connector, err := mssqlConnectorFor(options)
	if err != nil {
		return nil, nil, err
	}
	readDB := sql.OpenDB(mssqlPrefixConnector{inner: connector, prefix: prefix})
	readDB.SetMaxOpenConns(8)
	readDB.SetMaxIdleConns(8)
	writeDB := sql.OpenDB(mssqlPrefixConnector{inner: connector, prefix: prefix})
	writeDB.SetMaxOpenConns(4)
	writeDB.SetMaxIdleConns(4)
	return readDB, writeDB, nil
}

func mssqlConnectorFor(options DatabaseOptions) (driver.Connector, error) {
	dsn, err := options.mssqlDSN()
	if err != nil {
		return nil, err
	}
	configuration, err := msdsn.Parse(dsn)
	if err != nil {
		return nil, errors.New("SQL Server connection settings are invalid")
	}
	mode := strings.ToLower(strings.TrimSpace(options.SSLMode))
	if mode != "" {
		switch mode {
		case "disable":
			configuration.Encryption = msdsn.EncryptionDisabled
			configuration.TLSConfig = nil
		case "prefer":
			configuration.Encryption = msdsn.EncryptionOff
		case "require":
			configuration.Encryption = msdsn.EncryptionRequired
			configuration.TrustServerCertificate = true
		case "verify-ca", "verify-full":
			configuration.Encryption = msdsn.EncryptionRequired
			configuration.TrustServerCertificate = false
		default:
			return nil, fmt.Errorf("SQL Server sslmode %q is unsupported", mode)
		}
	}
	if options.SSLCA != "" || options.SSLCert != "" || options.SSLKey != "" {
		if (options.SSLCert == "") != (options.SSLKey == "") {
			return nil, errors.New("SQL Server client certificate and key must be configured together")
		}
		if mode == "disable" {
			return nil, errors.New("SQL Server TLS files cannot be used with sslmode disable")
		}
		if configuration.TLSConfig == nil {
			configuration.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: configuration.Host}
		}
		if options.SSLCA != "" {
			caPEM, readErr := os.ReadFile(options.SSLCA)
			if readErr != nil {
				return nil, fmt.Errorf("read SQL Server CA certificate: %w", readErr)
			}
			roots, poolErr := x509.SystemCertPool()
			if poolErr != nil || roots == nil {
				roots = x509.NewCertPool()
			}
			if !roots.AppendCertsFromPEM(caPEM) {
				return nil, errors.New("SQL Server CA file contains no PEM certificates")
			}
			configuration.TLSConfig.RootCAs = roots
			if mode == "" {
				configuration.TrustServerCertificate = false
				configuration.TLSConfig.InsecureSkipVerify = false
			}
		}
		if options.SSLCert != "" {
			certificate, certErr := tls.LoadX509KeyPair(options.SSLCert, options.SSLKey)
			if certErr != nil {
				return nil, fmt.Errorf("load SQL Server client certificate: %w", certErr)
			}
			configuration.TLSConfig.Certificates = append(configuration.TLSConfig.Certificates, certificate)
		}
		if mode == "" {
			configuration.Encryption = msdsn.EncryptionRequired
		}
	}
	return mssql.NewConnectorConfig(configuration), nil
}

func (connector mssqlPrefixConnector) Connect(ctx context.Context) (driver.Conn, error) {
	connection, err := connector.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &mssqlConn{Conn: connection, prefix: connector.prefix}, nil
}

func (connector mssqlPrefixConnector) Driver() driver.Driver {
	return &mssqlDriver{prefix: connector.prefix}
}

type mssqlDriver struct {
	prefix string
}

func (d *mssqlDriver) Open(dsn string) (driver.Conn, error) {
	connector, err := mssql.NewConnector(dsn)
	if err != nil {
		return nil, err
	}
	connection, err := connector.Connect(context.Background())
	if err != nil {
		return nil, err
	}
	return &mssqlConn{Conn: connection, prefix: d.prefix}, nil
}

func (connection *mssqlConn) Prepare(query string) (driver.Stmt, error) {
	statement, err := connection.Conn.Prepare(mssqlSQL(query, connection.prefix))
	if err != nil {
		return nil, err
	}
	return statement, nil
}

func (connection *mssqlConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if preparer, ok := connection.Conn.(driver.ConnPrepareContext); ok {
		statement, err := preparer.PrepareContext(ctx, mssqlSQL(query, connection.prefix))
		if err != nil {
			return nil, err
		}
		return statement, nil
	}
	return connection.Prepare(query)
}

func (connection *mssqlConn) ExecContext(ctx context.Context, query string, arguments []driver.NamedValue) (driver.Result, error) {
	query = mssqlSQL(query, connection.prefix)
	if mssqlInsert.MatchString(query) && mssqlNeedsGeneratedID(query, connection.prefix) {
		query = mssqlGeneratedIDQuery(query)
		rows, err := connection.query(ctx, query, arguments)
		if err != nil {
			return nil, err
		}
		defer func() { _ = rows.Close() }()
		values := make([]driver.Value, len(rows.Columns()))
		if err := rows.Next(values); err != nil {
			if errors.Is(err, io.EOF) {
				return mssqlResult{}, nil
			}
			return nil, err
		}
		id, ok := values[0].(int64)
		if !ok {
			return nil, fmt.Errorf("SQL Server generated ID has type %T", values[0])
		}
		return mssqlResult{rows: 1, id: id, hasID: true}, nil
	}
	if executor, ok := connection.Conn.(driver.ExecerContext); ok {
		return executor.ExecContext(ctx, query, arguments)
	}
	return nil, driver.ErrSkip
}

func (connection *mssqlConn) QueryContext(ctx context.Context, query string, arguments []driver.NamedValue) (driver.Rows, error) {
	return connection.query(ctx, mssqlSQL(query, connection.prefix), arguments)
}

func (connection *mssqlConn) query(ctx context.Context, query string, arguments []driver.NamedValue) (driver.Rows, error) {
	if querier, ok := connection.Conn.(driver.QueryerContext); ok {
		return querier.QueryContext(ctx, query, arguments)
	}
	return nil, driver.ErrSkip
}

func (result mssqlResult) LastInsertId() (int64, error) {
	if !result.hasID {
		return 0, errors.New("SQL Server does not expose an inserted ID for this statement")
	}
	return result.id, nil
}

func (result mssqlResult) RowsAffected() (int64, error) { return result.rows, nil }

func mssqlNeedsGeneratedID(query, prefix string) bool {
	match := mssqlAutoIDTable.FindStringSubmatch(query)
	if len(match) != 2 {
		return false
	}
	table := strings.TrimPrefix(strings.ToLower(match[1]), prefix)
	_, ok := mssqlAutoIDTables[table]
	return ok
}

func mssqlGeneratedIDQuery(query string) string {
	if strings.Contains(strings.ToUpper(query), "OUTPUT INSERTED.ID") {
		return query
	}
	if match := mssqlInsertColumns.FindStringIndex(query); len(match) == 2 {
		return query[:match[1]] + " OUTPUT INSERTED.id" + query[match[1]:]
	}
	return mssqlDefaultInsert.ReplaceAllString(query, "${1} OUTPUT INSERTED.id ${2}")
}

func mssqlSQL(query, prefix string) string {
	ignoreDuplicates := mssqlInsertIgnore.MatchString(query)
	if ignoreDuplicates {
		query = mssqlInsertIgnore.ReplaceAllString(query, "INSERT INTO")
	}
	query = rewriteMSSQLParameters(query)
	query = mssqlReplaceOutsideQuotes(query, func(statement string) string {
		return mssqlTableReference.ReplaceAllStringFunc(statement, func(match string) string {
			parts := mssqlTableReference.FindStringSubmatch(match)
			if len(parts) != 3 {
				return match
			}
			name := parts[2]
			lower := strings.ToLower(name)
			if lower == "dbo" || lower == "sys" || lower == "information_schema" ||
				strings.HasPrefix(lower, "srv_") || strings.HasPrefix(lower, "usr_") {
				return parts[1] + name
			}
			return parts[1] + "dbo.[" + prefix + name + "]"
		})
	})
	query = mssqlCreateTableGuard.ReplaceAllStringFunc(query, func(match string) string {
		parts := mssqlCreateTableGuard.FindStringSubmatch(match)
		if len(parts) != 2 {
			return match
		}
		return "IF OBJECT_ID(N'" + parts[1] + "', N'U') IS NULL CREATE TABLE " + parts[1]
	})
	query = mssqlAlterColumnGuard.ReplaceAllStringFunc(query, func(match string) string {
		parts := mssqlAlterColumnGuard.FindStringSubmatch(match)
		if len(parts) != 4 {
			return match
		}
		column := "[" + parts[2] + "]"
		return "IF COL_LENGTH(N'" + parts[1] + "', N'" + parts[2] + "') IS NULL ALTER TABLE " + parts[1] + " ADD " + column + " " + mssqlSQLTypes(parts[3])
	})
	query = mssqlAlterColumn.ReplaceAllString(query, "ALTER TABLE ${1} ADD ")
	query = mssqlIndexTable.ReplaceAllStringFunc(query, func(match string) string {
		parts := mssqlIndexTable.FindStringSubmatch(match)
		if len(parts) != 3 {
			return match
		}
		return parts[1] + "dbo.[" + prefix + parts[2] + "]"
	})
	query = mssqlCreateIndexGuard.ReplaceAllStringFunc(query, func(match string) string {
		parts := mssqlCreateIndexGuard.FindStringSubmatch(match)
		if len(parts) != 4 {
			return match
		}
		unique := strings.TrimSpace(parts[1])
		index := prefix + parts[2]
		guard := "IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'" + index + "' AND object_id = OBJECT_ID(N'" + parts[3] + "')) "
		return guard + "CREATE " + unique + "INDEX [" + index + "] ON " + parts[3]
	})
	query = mssqlIndexName.ReplaceAllString(query, "${1}"+prefix+"${2}")
	query = strings.ReplaceAll(query, "INTEGER PRIMARY KEY AUTOINCREMENT", "BIGINT IDENTITY(1,1) PRIMARY KEY")
	query = strings.ReplaceAll(query, "strftime('%s', 'now')", "DATEDIFF_BIG(SECOND, CONVERT(datetime2, '19700101'), SYSUTCDATETIME())")
	query = mssqlSQLTypes(mssqlIndexedTextTypes(query))
	query = mssqlReplaceOutsideQuotes(query, func(statement string) string {
		statement = mssqlNoCase.ReplaceAllString(statement, "LOWER($1) = LOWER($2)")
		statement = mssqlNoCaseSort.ReplaceAllString(statement, "LOWER($1)")
		return mssqlLimit.ReplaceAllStringFunc(statement, func(match string) string {
			parts := mssqlLimit.FindStringSubmatch(match)
			if len(parts) != 3 {
				return match
			}
			limit, offset := parts[1], parts[2]
			if offset == "" {
				offset = "0"
			}
			if limit == "-1" {
				return "OFFSET " + offset + " ROWS"
			}
			return "OFFSET " + offset + " ROWS FETCH NEXT " + limit + " ROWS ONLY"
		})
	})
	if ignoreDuplicates {
		query = "BEGIN TRY " + strings.TrimSpace(query) + "; END TRY BEGIN CATCH IF ERROR_NUMBER() NOT IN (2601, 2627) THROW; END CATCH"
	}
	return query
}

func mssqlSQLTypes(query string) string {
	query = strings.ReplaceAll(query, "BLOB", "VARBINARY(MAX)")
	query = strings.ReplaceAll(query, "INTEGER", "BIGINT")
	query = strings.ReplaceAll(query, "TEXT PRIMARY KEY", "NVARCHAR(255) PRIMARY KEY")
	query = strings.ReplaceAll(query, "TEXT UNIQUE", "NVARCHAR(255) UNIQUE")
	query = strings.ReplaceAll(query, "TEXT", "NVARCHAR(MAX)")
	query = strings.ReplaceAll(query, "NVARCHAR(MAX) PRIMARY KEY", "NVARCHAR(255) PRIMARY KEY")
	return query
}

func mssqlIndexedTextTypes(query string) string {
	match := mssqlDDLTable.FindStringSubmatch(query)
	if len(match) != 2 {
		return query
	}
	return mssqlIndexedTextTypesForTable(match[1], query)
}

func mssqlIndexedTextTypesForTable(table, query string) string {
	table = strings.ToLower(mssqlUnquoteIdentifier(table))
	table = strings.TrimPrefix(strings.TrimPrefix(table, "srv_"), "usr_")
	columns := mssqlIndexedTextColumns[table]
	for column := range columns {
		pattern := regexp.MustCompile(`(?i)(\[?` + column + `\]?\s+)TEXT\b`)
		query = pattern.ReplaceAllString(query, "${1}NVARCHAR(255)")
	}
	return query
}

func rewriteMSSQLParameters(query string) string {
	parameter := 1
	return mssqlReplaceOutsideQuotes(query, func(statement string) string {
		var out strings.Builder
		for index := 0; index < len(statement); index++ {
			if statement[index] == '?' {
				fmt.Fprintf(&out, "@p%d", parameter)
				parameter++
				continue
			}
			out.WriteByte(statement[index])
		}
		return out.String()
	})
}

func mssqlReplaceOutsideQuotes(query string, replace func(string) string) string {
	var out strings.Builder
	start := 0
	quote := byte(0)
	for index := 0; index < len(query); index++ {
		current := query[index]
		if quote == 0 {
			if current == '\'' || current == '"' || current == '[' {
				out.WriteString(replace(query[start:index]))
				start = index
				quote = current
			}
			continue
		}
		closing := quote
		if quote == '[' {
			closing = ']'
		}
		if current != closing {
			continue
		}
		if index+1 < len(query) && query[index+1] == closing {
			index++
			continue
		}
		out.WriteString(query[start : index+1])
		start = index + 1
		quote = 0
	}
	if quote == 0 {
		out.WriteString(replace(query[start:]))
	} else {
		out.WriteString(query[start:])
	}
	return out.String()
}

func mssqlTableColumnNames(ctx context.Context, db *sql.DB, table string) (map[string]bool, error) {
	table = mssqlUnquoteIdentifier(table)
	if !mssqlIdentifier.MatchString(table) {
		return nil, errors.New("SQL Server table name is invalid")
	}
	rows, err := db.QueryContext(ctx, `SELECT name FROM sys.columns WHERE object_id = OBJECT_ID(QUOTENAME(SCHEMA_NAME()) + N'.' + QUOTENAME(@p1))`, table)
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

func mssqlAddColumn(ctx context.Context, db *sql.DB, table, definition string) error {
	table = mssqlUnquoteIdentifier(table)
	if !mssqlIdentifier.MatchString(table) {
		return errors.New("SQL Server table name is invalid")
	}
	parts := postgresFirstIdentifier.FindStringSubmatch(strings.TrimSpace(definition))
	if len(parts) != 3 || !mssqlIdentifier.MatchString(parts[1]) {
		return errors.New("SQL Server column definition is invalid")
	}
	column := parts[1]
	definition = mssqlSQLTypes(mssqlIndexedTextTypesForTable(table, strings.TrimSpace(definition)))
	statement := "IF COL_LENGTH(N'dbo." + table + "', N'" + column + "') IS NULL ALTER TABLE dbo.[" + table + "] ADD [" + column + "] " + strings.TrimSpace(strings.TrimPrefix(definition, parts[1]))
	_, err := db.ExecContext(ctx, statement)
	if err != nil && mssqlIsColumnExistsError(err) {
		return nil
	}
	return err
}

func mssqlIsColumnExistsError(err error) bool {
	var databaseError mssql.Error
	return errors.As(err, &databaseError) && databaseError.Number == 2705
}

func mssqlUnquoteIdentifier(value string) string {
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(value, "dbo.")
	value = strings.TrimPrefix(value, "[dbo].")
	return strings.Trim(value, "[]")
}

var _ driver.Driver = (*mssqlDriver)(nil)
var _ driver.Connector = mssqlPrefixConnector{}
var _ driver.Conn = (*mssqlConn)(nil)
var _ driver.ConnPrepareContext = (*mssqlConn)(nil)
var _ driver.ExecerContext = (*mssqlConn)(nil)
var _ driver.QueryerContext = (*mssqlConn)(nil)
var _ driver.Pinger = (*mssqlConn)(nil)
var _ driver.ConnBeginTx = (*mssqlConn)(nil)

func (connection *mssqlConn) Ping(ctx context.Context) error {
	if pinger, ok := connection.Conn.(driver.Pinger); ok {
		return pinger.Ping(ctx)
	}
	return nil
}

func (connection *mssqlConn) BeginTx(ctx context.Context, options driver.TxOptions) (driver.Tx, error) {
	if beginner, ok := connection.Conn.(driver.ConnBeginTx); ok {
		return beginner.BeginTx(ctx, options)
	}
	if options.Isolation != driver.IsolationLevel(sql.LevelDefault) || options.ReadOnly {
		return nil, errors.New("SQL Server connection does not support requested transaction options")
	}
	return nil, errors.New("SQL Server connection does not support transactions")
}
