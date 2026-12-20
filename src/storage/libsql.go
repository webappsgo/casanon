package storage

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/tursodatabase/libsql-client-go/libsql"
)

type libSQLConnector struct {
	base   driver.Connector
	prefix string
}

type libSQLConn struct {
	driver.Conn
	prefix string
}

var libSQLTableName = regexp.MustCompile(`(?i)\b(CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?|ALTER\s+TABLE\s+|DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?|INSERT\s+(?:OR\s+IGNORE\s+)?INTO\s+|UPDATE\s+|DELETE\s+FROM\s+|FROM\s+|JOIN\s+|REFERENCES\s+)([a-z_][a-z0-9_]*)`)

func openLibSQLPair(options DatabaseOptions, prefix string) (*sql.DB, *sql.DB, error) {
	connector, err := newLibSQLConnector(options, prefix)
	if err != nil {
		return nil, nil, err
	}
	readDB := sql.OpenDB(connector)
	readDB.SetMaxOpenConns(8)
	readDB.SetMaxIdleConns(8)
	writeDB := sql.OpenDB(connector)
	writeDB.SetMaxOpenConns(4)
	writeDB.SetMaxIdleConns(4)
	return readDB, writeDB, nil
}

func newLibSQLConnector(options DatabaseOptions, prefix string) (driver.Connector, error) {
	connectionURL, err := validateLibSQLURL(options.URL)
	if err != nil {
		return nil, err
	}
	var connectorOptions []libsql.Option
	if options.Token != "" {
		connectorOptions = append(connectorOptions, libsql.WithAuthToken(options.Token))
	}
	base, err := libsql.NewConnector(connectionURL, connectorOptions...)
	if err != nil {
		return nil, errors.New("invalid libSQL connection URL or connector configuration")
	}
	return libSQLConnector{base: base, prefix: prefix}, nil
}

func validateLibSQLURL(value string) (string, error) {
	return validateLibSQLURLWithLookup(value, net.DefaultResolver.LookupIPAddr)
}

func validateLibSQLURLWithLookup(value string, lookup func(context.Context, string) ([]net.IPAddr, error)) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("libSQL requires a remote URL")
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return "", errors.New("libSQL URL must contain a host and must not contain user information or a fragment")
	}
	if parsed.RawQuery != "" {
		return "", errors.New("libSQL URL query parameters are not allowed; configure authentication with db.token")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "libsql", "https":
		return parsed.String(), nil
	case "http":
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := validatePrivateLibSQLHost(ctx, parsed.Hostname(), lookup); err != nil {
			return "", err
		}
		return parsed.String(), nil
	default:
		return "", errors.New("libSQL URL must use libsql, https, or private-network http")
	}
}

func validatePrivateLibSQLHost(ctx context.Context, host string, lookup func(context.Context, string) ([]net.IPAddr, error)) error {
	if ip := net.ParseIP(host); ip != nil {
		if privateLibSQLIP(ip) {
			return nil
		}
		return errors.New("libSQL http URLs require a loopback or private-network host")
	}
	addresses, err := lookup(ctx, host)
	if err != nil || len(addresses) == 0 {
		return errors.New("libSQL http host must resolve only to loopback or private-network addresses")
	}
	for _, address := range addresses {
		if !privateLibSQLIP(address.IP) {
			return errors.New("libSQL http host must resolve only to loopback or private-network addresses")
		}
	}
	return nil
}

func privateLibSQLIP(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		return v4[0] == 10 || v4[0] == 127 ||
			v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31 ||
			v4[0] == 192 && v4[1] == 168
	}
	if len(ip) != net.IPv6len {
		return false
	}
	return ip[0]&0xfe == 0xfc || ip.IsLoopback()
}

func (c libSQLConnector) Connect(ctx context.Context) (driver.Conn, error) {
	connection, err := c.base.Connect(ctx)
	if err != nil {
		return nil, errors.New("connect to configured libSQL database")
	}
	return &libSQLConn{Conn: connection, prefix: c.prefix}, nil
}

func (c libSQLConnector) Driver() driver.Driver {
	return c.base.Driver()
}

func (c *libSQLConn) Prepare(query string) (driver.Stmt, error) {
	statement, err := c.Conn.Prepare(libSQLSQL(query, c.prefix))
	if err != nil {
		return nil, err
	}
	return statement, nil
}

func (c *libSQLConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if connection, ok := c.Conn.(driver.ConnPrepareContext); ok {
		statement, err := connection.PrepareContext(ctx, libSQLSQL(query, c.prefix))
		if err != nil {
			return nil, err
		}
		return statement, nil
	}
	return c.Prepare(query)
}

func (c *libSQLConn) ExecContext(ctx context.Context, query string, arguments []driver.NamedValue) (driver.Result, error) {
	if executor, ok := c.Conn.(driver.ExecerContext); ok {
		return executor.ExecContext(ctx, libSQLSQL(query, c.prefix), arguments)
	}
	return nil, driver.ErrSkip
}

func (c *libSQLConn) QueryContext(ctx context.Context, query string, arguments []driver.NamedValue) (driver.Rows, error) {
	if querier, ok := c.Conn.(driver.QueryerContext); ok {
		return querier.QueryContext(ctx, libSQLSQL(query, c.prefix), arguments)
	}
	return nil, driver.ErrSkip
}

func (c *libSQLConn) BeginTx(ctx context.Context, options driver.TxOptions) (driver.Tx, error) {
	if connection, ok := c.Conn.(driver.ConnBeginTx); ok {
		return connection.BeginTx(ctx, options)
	}
	if options.Isolation != driver.IsolationLevel(sql.LevelDefault) || options.ReadOnly {
		return nil, errors.New("libSQL connection does not support the requested transaction options")
	}
	return nil, errors.New("libSQL connection does not support transactions")
}

func libSQLSQL(query, prefix string) string {
	query = libSQLTableName.ReplaceAllStringFunc(query, func(match string) string {
		parts := libSQLTableName.FindStringSubmatch(match)
		if len(parts) != 3 {
			return match
		}
		return parts[1] + libSQLPrefixedTable(parts[2], prefix)
	})
	query = postgresIndexTable.ReplaceAllStringFunc(query, func(match string) string {
		parts := postgresIndexTable.FindStringSubmatch(match)
		if len(parts) != 3 {
			return match
		}
		return parts[1] + libSQLPrefixedTable(parts[2], prefix)
	})
	query = postgresIndexName.ReplaceAllString(query, "${1}"+prefix+"${2}")
	return query
}

func libSQLPrefixedTable(name, prefix string) string {
	switch strings.ToLower(name) {
	case "sqlite_master", "sqlite_schema", "sqlite_temp_master", "sqlite_temp_schema":
		return name
	default:
		return postgresPrefixedTable(name, prefix)
	}
}

var _ driver.Connector = libSQLConnector{}
var _ driver.Conn = (*libSQLConn)(nil)
var _ driver.ConnPrepareContext = (*libSQLConn)(nil)
var _ driver.ExecerContext = (*libSQLConn)(nil)
var _ driver.QueryerContext = (*libSQLConn)(nil)
var _ driver.ConnBeginTx = (*libSQLConn)(nil)
