package storage

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

var mysqlTableName = regexp.MustCompile(`(?i)\b(CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?|ALTER\s+TABLE\s+|DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?|INSERT\s+(?:IGNORE\s+)?INTO\s+|UPDATE\s+|DELETE\s+FROM\s+|FROM\s+|JOIN\s+|REFERENCES\s+)([a-z_][a-z0-9_]*)`)
var mysqlIndexName = regexp.MustCompile(`(?i)\b(CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?)(idx_[a-z0-9_]+)`)
var mysqlIndexTable = regexp.MustCompile(`(?i)\b(CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?[a-z_][a-z0-9_]*\s+ON\s+)([a-z_][a-z0-9_]*)`)
var mysqlIndexCreate = regexp.MustCompile(`(?i)^\s*CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-z_][a-z0-9_]*)\s+ON\s+([a-z_][a-z0-9_]*)`)
var mysqlAddColumnStatement = regexp.MustCompile(`(?i)^\s*ALTER\s+TABLE\s+[a-z_][a-z0-9_]*\s+ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?[a-z_][a-z0-9_]*\b`)
var mysqlAddColumnIfNotExists = regexp.MustCompile(`(?i)(\bADD\s+(?:COLUMN\s+)?)IF\s+NOT\s+EXISTS\s+`)
var mysqlIndexIfNotExists = regexp.MustCompile(`(?i)(\bINDEX\s+)IF\s+NOT\s+EXISTS\s+`)
var mysqlCreateAutoID = regexp.MustCompile(`(?i)\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b`)
var mysqlCreateIntegerPrimary = regexp.MustCompile(`(?i)\bINTEGER\s+PRIMARY\s+KEY\b`)
var mysqlNoCaseCompare = regexp.MustCompile(`(?i)\b([a-z_][a-z0-9_.]*)\s*=\s*(\?)\s+COLLATE\s+NOCASE\b`)
var mysqlNoCaseSort = regexp.MustCompile(`(?i)\b([a-z_][a-z0-9_.]*)\s+COLLATE\s+NOCASE\b`)
var mysqlInsertIgnore = regexp.MustCompile(`(?i)\bINSERT\s+OR\s+IGNORE\s+INTO\b`)
var mysqlConflictNothing = regexp.MustCompile(`(?is)\bON\s+CONFLICT(?:\s*\(([^)]*)\))?\s+DO\s+NOTHING\b`)
var mysqlConflictUpdate = regexp.MustCompile(`(?is)\bON\s+CONFLICT(?:\s*\(([^)]*)\))?\s+DO\s+UPDATE\s+SET\s+(.+?)(?:\s+WHERE\s+(.+?))?\s*;?\s*$`)
var mysqlExcludedColumn = regexp.MustCompile(`(?i)\bexcluded\.([a-z_][a-z0-9_]*)`)
var mysqlTextKey = regexp.MustCompile(`(?i)\b(TEXT)\s+(PRIMARY\s+KEY|NOT\s+NULL\s+UNIQUE|UNIQUE)`)
var mysqlTextIndexColumn = regexp.MustCompile(`(?i)\b(token_hash|jti_hash|tracking_id|fingerprint|username|email|host)\s+TEXT\b`)
var mysqlIdentifier = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
var mysqlColumnDefinition = regexp.MustCompile(`^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s+.+$`)

type mysqlConnector struct {
	base   driver.Connector
	prefix string
}

type mysqlDriver struct {
	base   driver.Driver
	prefix string
}

type mysqlConn struct {
	driver.Conn
	prefix string
}

type mysqlRowsAffected int64

func openMySQLPair(options DatabaseOptions, prefix string) (*sql.DB, *sql.DB, error) {
	config, err := mysqlConfig(options)
	if err != nil {
		return nil, nil, err
	}
	base, err := mysql.NewConnector(config)
	if err != nil {
		return nil, nil, errors.New("invalid MySQL connection settings")
	}
	connector := mysqlConnector{base: base, prefix: prefix}
	readDB := sql.OpenDB(connector)
	readDB.SetMaxOpenConns(8)
	readDB.SetMaxIdleConns(8)
	writeDB := sql.OpenDB(connector)
	writeDB.SetMaxOpenConns(4)
	writeDB.SetMaxIdleConns(4)
	return readDB, writeDB, nil
}

func mysqlConfig(options DatabaseOptions) (*mysql.Config, error) {
	config := mysql.NewConfig()
	config.Loc = time.UTC
	config.ParseTime = true
	if config.Params == nil {
		config.Params = make(map[string]string)
	}
	config.Params["charset"] = "utf8mb4"
	sslMode := options.SSLMode
	if strings.TrimSpace(options.URL) != "" {
		if sslMode == "" {
			parsed, err := url.Parse(options.URL)
			if err != nil {
				return nil, errors.New("invalid MySQL URL")
			}
			sslMode = parsed.Query().Get("sslmode")
		}
		if err := mysqlURLConfig(config, options.URL); err != nil {
			return nil, err
		}
	} else {
		if strings.TrimSpace(options.Host) == "" || strings.TrimSpace(options.Name) == "" || strings.TrimSpace(options.Username) == "" {
			return nil, errors.New("MySQL host, database name, and user are required")
		}
		config.User = options.Username
		config.Passwd = options.Password
		config.DBName = options.Name
		host := strings.Trim(strings.TrimPrefix(options.Host, "unix://"), "[]")
		if strings.HasPrefix(host, "/") {
			config.Net = "unix"
			config.Addr = host
		} else {
			port := int64(3306)
			if options.Port > 0 {
				port = options.Port
			}
			if options.Port < 0 || port > 65535 {
				return nil, errors.New("MySQL port must be between 1 and 65535")
			}
			config.Net = "tcp"
			config.Addr = net.JoinHostPort(host, strconv.FormatInt(port, 10))
		}
	}
	if err := configureMySQLTLS(config, sslMode, options.SSLCA, options.SSLCert, options.SSLKey); err != nil {
		return nil, err
	}
	return config, nil
}

func mysqlURLConfig(config *mysql.Config, rawURL string) error {
	if config.Params == nil {
		config.Params = make(map[string]string)
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "mysql" && parsed.Scheme != "mariadb" || parsed.Hostname() == "" {
		return errors.New("MySQL URL must use mysql or mariadb scheme and include a host")
	}
	config.Net = "tcp"
	host := parsed.Hostname()
	port := parsed.Port()
	if port == "" {
		port = "3306"
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return errors.New("MySQL URL has an invalid port")
	}
	config.Addr = net.JoinHostPort(host, port)
	if parsed.User != nil {
		config.User = parsed.User.Username()
		config.Passwd, _ = parsed.User.Password()
	}
	if config.User == "" {
		return errors.New("MySQL URL must include a database user")
	}
	databaseName := strings.TrimPrefix(parsed.Path, "/")
	if databaseName == "" {
		return errors.New("MySQL URL must include a database name")
	}
	config.DBName = databaseName
	for key, values := range parsed.Query() {
		if strings.EqualFold(key, "sslmode") {
			if len(values) != 1 {
				return errors.New("MySQL URL has an invalid sslmode option")
			}
			continue
		}
		if strings.EqualFold(key, "ssl") {
			if len(values) != 1 {
				return errors.New("MySQL URL has an invalid ssl option")
			}
			config.Params["tls"] = normalizeMySQLTLSValue(values[0])
			continue
		}
		if strings.EqualFold(key, "tls") {
			if len(values) != 1 {
				return errors.New("MySQL URL has an invalid tls option")
			}
			config.Params["tls"] = normalizeMySQLTLSValue(values[0])
			continue
		}
		if len(values) == 0 {
			config.Params[key] = ""
		} else {
			config.Params[key] = values[len(values)-1]
		}
	}
	return nil
}

func normalizeMySQLTLSValue(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "false", "disabled", "disable", "off":
		return "false"
	case "optional", "preferred", "prefer":
		return "preferred"
	case "skip-verify", "skip_verify":
		return "skip-verify"
	case "true", "required", "require", "on":
		return "skip-verify"
	default:
		return value
	}
}

func configureMySQLTLS(config *mysql.Config, mode, caFile, certFile, keyFile string) error {
	if config.Params == nil {
		config.Params = make(map[string]string)
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" && caFile != "" {
		mode = "verify-full"
	} else if mode == "" && certFile != "" {
		mode = "require"
	}
	if (certFile == "") != (keyFile == "") {
		return errors.New("MySQL client certificate and key must be configured together")
	}
	if (mode == "disable" || mode == "disabled") && (caFile != "" || certFile != "" || keyFile != "") {
		return errors.New("MySQL sslmode disable cannot be combined with ssl_ca, ssl_cert, or ssl_key")
	}
	if mode == "" {
		return nil
	}
	if mode == "disable" || mode == "disabled" {
		config.Params["tls"] = "false"
		return nil
	}
	if mode == "prefer" && caFile == "" && certFile == "" {
		config.Params["tls"] = "preferred"
		return nil
	}
	if mode != "require" && mode != "verify-ca" && mode != "verify-full" && mode != "skip-verify" {
		return fmt.Errorf("unsupported MySQL sslmode %q", mode)
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		caPEM, err := os.ReadFile(caFile)
		if err != nil {
			return errors.New("could not read MySQL ssl_ca file")
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(caPEM) {
			return errors.New("MySQL ssl_ca file contains no valid certificates")
		}
		tlsConfig.RootCAs = roots
	}
	if certFile != "" {
		certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return errors.New("could not load MySQL client certificate and key")
		}
		tlsConfig.Certificates = []tls.Certificate{certificate}
	}
	if mode == "require" || mode == "prefer" || mode == "skip-verify" {
		tlsConfig.InsecureSkipVerify = true
	}
	if mode == "verify-ca" {
		tlsConfig.InsecureSkipVerify = true
		tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("MySQL TLS peer did not provide a certificate")
			}
			intermediates := x509.NewCertPool()
			for _, certificate := range state.PeerCertificates[1:] {
				intermediates.AddCert(certificate)
			}
			_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: tlsConfig.RootCAs, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
			return err
		}
	}
	config.TLS = tlsConfig
	if mode == "prefer" {
		config.AllowFallbackToPlaintext = true
	}
	delete(config.Params, "tls")
	return nil
}

func (c mysqlConnector) Connect(ctx context.Context) (driver.Conn, error) {
	connection, err := c.base.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &mysqlConn{Conn: connection, prefix: c.prefix}, nil
}

func (c mysqlConnector) Driver() driver.Driver {
	return mysqlDriver{base: c.base.Driver(), prefix: c.prefix}
}

func (d mysqlDriver) Open(name string) (driver.Conn, error) {
	connection, err := d.base.Open(name)
	if err != nil {
		return nil, err
	}
	return &mysqlConn{Conn: connection, prefix: d.prefix}, nil
}

func (c *mysqlConn) Prepare(query string) (driver.Stmt, error) {
	statement, err := c.Conn.Prepare(mysqlSQL(query, c.prefix))
	if err != nil {
		return nil, err
	}
	return statement, nil
}

func (c *mysqlConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if connection, ok := c.Conn.(driver.ConnPrepareContext); ok {
		statement, err := connection.PrepareContext(ctx, mysqlSQL(query, c.prefix))
		if err != nil {
			return nil, err
		}
		return statement, nil
	}
	return c.Prepare(query)
}

func (c *mysqlConn) ExecContext(ctx context.Context, query string, arguments []driver.NamedValue) (driver.Result, error) {
	query, arguments, err := mysqlRewrite(query, c.prefix, arguments)
	if err != nil {
		return nil, err
	}
	if match := mysqlIndexCreate.FindStringSubmatch(query); len(match) == 3 {
		exists, err := c.mysqlIndexExists(ctx, match[1], match[2])
		if err != nil {
			return nil, err
		}
		if exists {
			return mysqlRowsAffected(0), nil
		}
	}
	executor, ok := c.Conn.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	result, err := executor.ExecContext(ctx, query, arguments)
	if err == nil {
		return result, nil
	}
	if mysqlDuplicateIndex(err) && mysqlIndexCreate.MatchString(query) || mysqlDuplicateColumn(err) && mysqlAddColumnStatement.MatchString(query) {
		return mysqlRowsAffected(0), nil
	}
	return nil, err
}

func (c *mysqlConn) QueryContext(ctx context.Context, query string, arguments []driver.NamedValue) (driver.Rows, error) {
	querier, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	query, arguments, err := mysqlRewrite(query, c.prefix, arguments)
	if err != nil {
		return nil, err
	}
	return querier.QueryContext(ctx, query, arguments)
}

func (c *mysqlConn) BeginTx(ctx context.Context, options driver.TxOptions) (driver.Tx, error) {
	connection, ok := c.Conn.(driver.ConnBeginTx)
	if !ok {
		return nil, errors.New("MySQL driver does not support transaction options")
	}
	return connection.BeginTx(ctx, options)
}

func (c *mysqlConn) Ping(ctx context.Context) error {
	connection, ok := c.Conn.(driver.Pinger)
	if !ok {
		return nil
	}
	return connection.Ping(ctx)
}

func (c *mysqlConn) mysqlIndexExists(ctx context.Context, index, table string) (bool, error) {
	querier, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return false, errors.New("MySQL connection cannot check index state")
	}
	rows, err := querier.QueryContext(ctx, `SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?`, []driver.NamedValue{{Ordinal: 1, Value: table}, {Ordinal: 2, Value: index}})
	if err != nil {
		return false, err
	}
	defer func() { _ = rows.Close() }()
	values := make([]driver.Value, len(rows.Columns()))
	if err := rows.Next(values); err != nil {
		return false, err
	}
	count, ok := values[0].(int64)
	if !ok {
		return false, fmt.Errorf("MySQL index count has type %T", values[0])
	}
	return count > 0, nil
}

func mysqlTableColumnNames(ctx context.Context, db *sql.DB, table string) (map[string]bool, error) {
	if db == nil || !mysqlIdentifier.MatchString(table) {
		return nil, errors.New("MySQL table name is invalid")
	}
	rows, err := db.QueryContext(ctx, `SELECT column_name FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ?`, table)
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

func mysqlAddColumn(ctx context.Context, db *sql.DB, table, definition string) error {
	if !mysqlIdentifier.MatchString(table) {
		return errors.New("MySQL table name is invalid")
	}
	column := mysqlColumnDefinition.FindStringSubmatch(definition)
	if len(column) != 2 || strings.ContainsAny(definition, ";`") || strings.Contains(definition, "--") || strings.Contains(definition, "/*") {
		return errors.New("MySQL column definition is invalid")
	}
	columns, err := mysqlTableColumnNames(ctx, db, table)
	if err != nil {
		return err
	}
	if columns[strings.ToLower(column[1])] {
		return nil
	}
	if _, err := db.ExecContext(ctx, "ALTER TABLE "+table+" ADD COLUMN "+strings.TrimSpace(definition)); err != nil && !mysqlDuplicateColumn(err) {
		return err
	}
	return nil
}

func (r mysqlRowsAffected) LastInsertId() (int64, error) { return 0, nil }
func (r mysqlRowsAffected) RowsAffected() (int64, error) { return int64(r), nil }

func mysqlDuplicateIndex(err error) bool {
	var mysqlErr *mysql.MySQLError
	return errors.As(err, &mysqlErr) && mysqlErr.Number == 1061
}

func mysqlDuplicateColumn(err error) bool {
	var mysqlErr *mysql.MySQLError
	return errors.As(err, &mysqlErr) && mysqlErr.Number == 1060
}

func mysqlSQL(query, prefix string) string {
	return mysqlSQLCommon(mysqlConflictSQL(query), prefix)
}

func mysqlRewrite(query, prefix string, arguments []driver.NamedValue) (string, []driver.NamedValue, error) {
	query, arguments, err := mysqlRewriteConflict(query, arguments)
	if err != nil {
		return "", nil, err
	}
	return mysqlSQLCommon(query, prefix), arguments, nil
}

func mysqlConflictSQL(query string) string {
	return mysqlConflictNothing.ReplaceAllStringFunc(mysqlConflictUpdate.ReplaceAllStringFunc(query, func(match string) string {
		parts := mysqlConflictUpdate.FindStringSubmatch(match)
		if len(parts) != 4 {
			return match
		}
		assignments := mysqlExcludedColumn.ReplaceAllString(parts[2], "VALUES($1)")
		if parts[3] != "" {
			assignments = strings.TrimSpace(assignments)
		}
		return "ON DUPLICATE KEY UPDATE " + assignments
	}), func(match string) string {
		parts := mysqlConflictNothing.FindStringSubmatch(match)
		if len(parts) != 2 || strings.TrimSpace(parts[1]) == "" {
			return "ON DUPLICATE KEY UPDATE id = id"
		}
		column := strings.TrimSpace(strings.Split(parts[1], ",")[0])
		return "ON DUPLICATE KEY UPDATE " + column + " = " + column
	})
}

func mysqlRewriteConflict(query string, arguments []driver.NamedValue) (string, []driver.NamedValue, error) {
	match := mysqlConflictUpdate.FindStringSubmatchIndex(query)
	if match == nil {
		return mysqlConflictSQL(query), arguments, nil
	}
	prefix := query[:match[0]]
	conflictColumns := strings.TrimSpace(query[match[2]:match[3]])
	assignmentsText := strings.TrimSpace(query[match[4]:match[5]])
	condition := ""
	if match[6] >= 0 {
		condition = strings.TrimSpace(query[match[6]:match[7]])
	}
	assignments := splitMySQLAssignments(assignmentsText)
	insertCount := mysqlQuestionCount(prefix)
	assignmentCounts := make([]int, len(assignments))
	assignmentCount := 0
	for index, assignment := range assignments {
		assignmentCounts[index] = mysqlQuestionCount(assignment)
		assignmentCount += assignmentCounts[index]
	}
	conditionCount := mysqlQuestionCount(condition)
	if len(arguments) != insertCount+assignmentCount+conditionCount {
		return "", nil, fmt.Errorf("MySQL upsert has %d parameters, want %d", len(arguments), insertCount+assignmentCount+conditionCount)
	}
	insertArguments := arguments[:insertCount]
	assignmentArguments := arguments[insertCount : insertCount+assignmentCount]
	conditionArguments := arguments[insertCount+assignmentCount:]
	rewritten := make([]string, 0, len(assignments))
	rewrittenArguments := append([]driver.NamedValue(nil), insertArguments...)
	assignmentOffset := 0
	for index, assignment := range assignments {
		assignmentArgs := assignmentArguments[assignmentOffset : assignmentOffset+assignmentCounts[index]]
		assignmentOffset += assignmentCounts[index]
		assignment = mysqlExcludedColumn.ReplaceAllString(assignment, "VALUES($1)")
		if condition != "" {
			parts := strings.SplitN(assignment, "=", 2)
			if len(parts) != 2 {
				return "", nil, errors.New("invalid MySQL upsert assignment")
			}
			column := strings.TrimSpace(parts[0])
			rewritten = append(rewritten, column+" = IF(("+condition+"), "+strings.TrimSpace(parts[1])+", "+column+")")
			rewrittenArguments = append(rewrittenArguments, conditionArguments...)
		} else {
			rewritten = append(rewritten, assignment)
		}
		rewrittenArguments = append(rewrittenArguments, assignmentArgs...)
	}
	for index := range rewrittenArguments {
		rewrittenArguments[index].Ordinal = index + 1
	}
	conflict := "ON DUPLICATE KEY UPDATE " + strings.Join(rewritten, ", ")
	if conflictColumns == "" {
		conflictColumns = "id"
	}
	return query[:match[0]] + conflict + strings.TrimSpace(query[match[1]:]), rewrittenArguments, nil
}

func splitMySQLAssignments(value string) []string {
	var result []string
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
		if current == '\'' || current == '"' || current == '`' {
			quote = current
			continue
		}
		switch current {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				result = append(result, strings.TrimSpace(value[start:index]))
				start = index + 1
			}
		}
	}
	if strings.TrimSpace(value[start:]) != "" {
		result = append(result, strings.TrimSpace(value[start:]))
	}
	return result
}

func mysqlQuestionCount(value string) int {
	count := 0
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
		if current == '\'' || current == '"' || current == '`' {
			quote = current
			continue
		}
		if current == '?' {
			count++
		}
	}
	return count
}

func mysqlSQLCommon(query, prefix string) string {
	query = mysqlInsertIgnore.ReplaceAllString(query, "INSERT IGNORE INTO")
	query = mysqlTableName.ReplaceAllStringFunc(query, func(match string) string {
		parts := mysqlTableName.FindStringSubmatch(match)
		if len(parts) != 3 {
			return match
		}
		return parts[1] + mysqlPrefixedTable(parts[2], prefix)
	})
	query = mysqlIndexTable.ReplaceAllStringFunc(query, func(match string) string {
		parts := mysqlIndexTable.FindStringSubmatch(match)
		if len(parts) != 3 {
			return match
		}
		return parts[1] + mysqlPrefixedTable(parts[2], prefix)
	})
	query = mysqlIndexName.ReplaceAllString(query, "${1}"+prefix+"${2}")
	query = mysqlIndexIfNotExists.ReplaceAllString(query, "${1}")
	query = mysqlAddColumnIfNotExists.ReplaceAllString(query, "${1}")
	query = mysqlCreateAutoID.ReplaceAllString(query, "BIGINT AUTO_INCREMENT PRIMARY KEY")
	query = mysqlCreateIntegerPrimary.ReplaceAllString(query, "BIGINT PRIMARY KEY")
	query = strings.ReplaceAll(query, "BLOB", "MEDIUMBLOB")
	query = strings.ReplaceAll(query, "strftime('%s', 'now')", "UNIX_TIMESTAMP()")
	query = strings.ReplaceAll(query, "strftime('%Y-%m-%dT%H:%M:%SZ', 'now')", "UTC_TIMESTAMP()")
	query = mysqlNoCaseCompare.ReplaceAllString(query, "LOWER($1) = LOWER($2)")
	query = mysqlNoCaseSort.ReplaceAllString(query, "LOWER($1)")
	query = mysqlTextKey.ReplaceAllString(query, "VARCHAR(255) $2")
	query = mysqlTextIndexColumn.ReplaceAllString(query, "$1 VARCHAR(255)")
	query = regexp.MustCompile(`(?i)\bLIMIT\s+-1\s+OFFSET\s+([0-9]+)`).ReplaceAllString(query, "LIMIT 18446744073709551615 OFFSET $1")
	return quoteMySQLKeywords(query)
}

func mysqlPrefixedTable(name, prefix string) string {
	lowerName := strings.ToLower(name)
	if lowerName == "information_schema" || lowerName == "mysql" || lowerName == "performance_schema" || lowerName == "sys" || strings.HasPrefix(lowerName, "srv_") || strings.HasPrefix(lowerName, "usr_") {
		return name
	}
	return prefix + name
}

func quoteMySQLKeywords(query string) string {
	var out strings.Builder
	quote := byte(0)
	for index := 0; index < len(query); {
		current := query[index]
		if quote != 0 {
			out.WriteByte(current)
			index++
			if current == quote {
				if index < len(query) && query[index] == quote {
					out.WriteByte(query[index])
					index++
				} else {
					quote = 0
				}
			}
			continue
		}
		if current == '\'' || current == '"' || current == '`' {
			quote = current
			out.WriteByte(current)
			index++
			continue
		}
		if current == '_' || current >= 'a' && current <= 'z' || current >= 'A' && current <= 'Z' {
			end := index + 1
			for end < len(query) && (query[end] == '_' || query[end] >= 'a' && query[end] <= 'z' || query[end] >= 'A' && query[end] <= 'Z' || query[end] >= '0' && query[end] <= '9') {
				end++
			}
			word := query[index:end]
			lowerWord := strings.ToLower(word)
			previous := strings.ToUpper(strings.TrimSpace(out.String()))
			if lowerWord == "groups" || lowerWord == "key" && !strings.HasSuffix(previous, "PRIMARY") && !strings.HasSuffix(previous, "FOREIGN") && !strings.HasSuffix(previous, "DUPLICATE") {
				out.WriteByte('`')
				out.WriteString(word)
				out.WriteByte('`')
			} else {
				out.WriteString(word)
			}
			index = end
			continue
		}
		out.WriteByte(current)
		index++
	}
	return out.String()
}

var _ driver.Driver = mysqlDriver{}
var _ driver.Conn = (*mysqlConn)(nil)
var _ driver.ConnPrepareContext = (*mysqlConn)(nil)
var _ driver.ExecerContext = (*mysqlConn)(nil)
var _ driver.QueryerContext = (*mysqlConn)(nil)
var _ driver.ConnBeginTx = (*mysqlConn)(nil)
var _ driver.Pinger = (*mysqlConn)(nil)
var _ driver.Connector = mysqlConnector{}
