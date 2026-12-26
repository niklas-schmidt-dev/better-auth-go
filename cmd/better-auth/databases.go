package main

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/microsoft/go-mssqldb"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/connstring"
	_ "modernc.org/sqlite"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mongodb"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mssql"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mysql"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/postgres"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/sqlite"
	"github.com/niklas-schmidt-dev/better-auth-go/cli"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// dialects write statements without a connection.
var dialects = map[string]func() db.SchemaWriter{
	"postgres": func() db.SchemaWriter { return postgres.New(nil, postgres.Options{}) },
	"mysql":    func() db.SchemaWriter { return mysql.New(nil, mysql.Options{}) },
	"sqlite":   func() db.SchemaWriter { return sqlite.New(nil, sqlite.Options{}) },
	"mssql":    func() db.SchemaWriter { return mssql.New(nil, mssql.Options{}) },
}

// kindOf tells the database from the form of a connection string.
func kindOf(dsn string) string {
	scheme, _, _ := strings.Cut(dsn, ":")
	switch strings.ToLower(scheme) {
	case "postgres", "postgresql":
		return "postgres"
	case "mysql", "mariadb":
		return "mysql"
	case "sqlserver", "mssql":
		return "mssql"
	case "mongodb", "mongodb+srv":
		return "mongodb"
	case "sqlite", "sqlite3", "file":
		return "sqlite"
	}
	switch {
	case strings.Contains(dsn, "@tcp(") || strings.Contains(dsn, "@unix("):
		return "mysql"
	case strings.Contains(dsn, "host=") || strings.Contains(dsn, "dbname="):
		return "postgres"
	case strings.HasSuffix(dsn, ".db") || strings.HasSuffix(dsn, ".sqlite") || strings.HasSuffix(dsn, ".sqlite3"):
		return "sqlite"
	}
	return ""
}

// connect opens a pool. Its errors do not show the password.
func connect(dsn, command string) (opener db.Opener, closePool func(), err error) {
	open := func(driver, dsn, password string, adapter func(*sql.DB) db.Opener) (db.Opener, func(), error) {
		pool, err := sql.Open(driver, dsn)
		if err != nil {
			return nil, nil, hide(err, dsn, password)
		}
		return adapter(pool), func() { _ = pool.Close() }, nil
	}
	password := ""
	if u, err := url.Parse(dsn); err == nil {
		password, _ = u.User.Password()
	}
	switch kindOf(dsn) {
	case "postgres":
		pool, err := pgxpool.New(context.Background(), dsn)
		if err != nil {
			return nil, nil, hide(err, dsn, password)
		}
		return postgres.New(pool, postgres.Options{}), pool.Close, nil
	case "mysql":
		c, err := mysqlConfig(dsn, password)
		if err != nil {
			return nil, nil, err
		}
		c.ParseTime = true
		connector, err := mysqldriver.NewConnector(c)
		if err != nil {
			return nil, nil, hide(err, dsn, c.Passwd)
		}
		pool := sql.OpenDB(connector)
		return mysql.New(pool, mysql.Options{}), func() { _ = pool.Close() }, nil
	case "mssql":
		if rest, ok := strings.CutPrefix(dsn, "mssql:"); ok {
			dsn = "sqlserver:" + rest
		}
		return open("sqlserver", dsn, password, func(p *sql.DB) db.Opener { return mssql.New(p, mssql.Options{}) })
	case "sqlite":
		file, err := sqliteFile(dsn, command)
		if err != nil {
			return nil, nil, err
		}
		return open("sqlite", file, "", func(p *sql.DB) db.Opener { return sqlite.New(p, sqlite.Options{}) })
	case "mongodb":
		parsed, err := connstring.ParseAndValidate(dsn)
		if err != nil {
			return nil, nil, hide(err, dsn, password)
		}
		if parsed.Database == "" {
			return nil, nil, cli.Usagef("the connection string names no database, as in mongodb://host/app")
		}
		client, err := mongo.Connect(options.Client().ApplyURI(dsn))
		if err != nil {
			return nil, nil, hide(err, dsn, password)
		}
		return mongodb.New(client.Database(parsed.Database), mongodb.Options{}), func() { _ = client.Disconnect(context.Background()) }, nil
	}
	return nil, nil, cli.Usagef("the connection string names no known database, want a URL that starts with postgres://, mysql://, sqlite:, sqlserver:// or mongodb://")
}

// mysqlConfig reads the format of the Go driver and URLs, which most other tools
// use.
func mysqlConfig(dsn, password string) (*mysqldriver.Config, error) {
	if !strings.Contains(dsn, "://") {
		c, err := mysqldriver.ParseDSN(dsn)
		if err != nil { // may quote parts of the string
			return nil, cli.Usagef("the connection string for MySQL is not valid")
		}
		return c, nil
	}
	u, err := url.Parse(dsn)
	if err != nil {
		return nil, cli.Usagef("the URL of the database is not valid")
	}
	port := u.Port()
	if port == "" {
		port = "3306"
	}
	// The parameters are those of the Go driver.
	c, err := mysqldriver.ParseDSN("/?" + u.RawQuery)
	if err != nil {
		return nil, cli.Usagef("the parameters in the URL of the database are not valid: %w", hide(err, dsn, password))
	}
	c.User = u.User.Username()
	c.Passwd = password
	c.Net, c.Addr = "tcp", net.JoinHostPort(u.Hostname(), port)
	c.DBName = strings.TrimPrefix(u.Path, "/")
	return c, nil
}

// sqliteFile returns the URI of a file. Only a migration creates a missing one;
// for generate it counts as an empty database.
func sqliteFile(dsn, command string) (string, error) {
	path := dsn
	for _, prefix := range []string{"sqlite3:", "sqlite:", "file:"} {
		if rest, ok := strings.CutPrefix(path, prefix); ok {
			path = rest
			break
		}
	}
	path = strings.TrimPrefix(path, "//")
	path, query, _ := strings.Cut(path, "?")
	if path == "" || path == ":memory:" {
		return "", cli.Usagef("the connection string names no file")
	}
	if _, err := os.Stat(path); os.IsNotExist(err) && command != "migrate" {
		if command == "generate" {
			return ":memory:", nil
		}
		return "", fmt.Errorf("there is no database at %s", path)
	}
	params, err := url.ParseQuery(query)
	if err != nil {
		return "", cli.Usagef("the parameters of the connection string are not valid")
	}
	params.Add("_pragma", "foreign_keys(1)")
	params.Add("_pragma", "busy_timeout(5000)")
	return "file:" + (&url.URL{Path: path}).EscapedPath() + "?" + params.Encode(), nil
}
