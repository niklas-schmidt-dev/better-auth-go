package organization_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"os"
	"strings"
	"testing"

	mysqldriver "github.com/go-sql-driver/mysql"
	_ "github.com/microsoft/go-mssqldb"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mongodb"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mssql"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mysql"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// database is one kind of database for tests of what depends on it.
type database struct {
	name    string
	options betterauthtest.Options
	open    func(t *testing.T) db.Opener // instead of that of options
	// transactions is false if the database cannot roll back.
	transactions bool
}

func (d database) configure(t *testing.T) func(*betterauth.Config) {
	if d.open == nil {
		return nil
	}
	o := d.open(t)
	return func(c *betterauth.Config) { c.Database = o }
}

var databases = []database{
	{name: "sqlite", options: betterauthtest.Options{Database: "sqlite"}, transactions: true},
	{name: "memory", options: betterauthtest.Options{Database: "memory"}, transactions: true},
	{name: "postgres", options: betterauthtest.Options{Database: "postgres"}, transactions: true},
	{name: "mysql", open: func(t *testing.T) db.Opener { return mysql.New(newMySQL(t), mysql.Options{}) }, transactions: true},
	{name: "mysql without transactions", open: func(t *testing.T) db.Opener { return mysql.New(newMySQL(t), mysql.Options{DisableTransactions: true}) }},
	{name: "mssql", open: func(t *testing.T) db.Opener { return mssql.New(newMSSQL(t), mssql.Options{}) }, transactions: true},
	{name: "mongodb", open: func(t *testing.T) db.Opener { return mongodb.New(newMongo(t), mongodb.Options{}) }, transactions: true},
}

func variable(t *testing.T, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		t.Skip(name + " is not set, see scripts/testdb.sh")
	}
	return v
}

func newMySQL(t *testing.T) *sql.DB {
	t.Helper()
	config, err := mysqldriver.ParseDSN(variable(t, "BETTERAUTH_TEST_MYSQL"))
	if err != nil {
		t.Fatal(err)
	}
	open := func(c *mysqldriver.Config) *sql.DB {
		connector, err := mysqldriver.NewConnector(c)
		if err != nil {
			t.Fatal(err)
		}
		pool := sql.OpenDB(connector)
		pool.SetMaxOpenConns(6)
		t.Cleanup(func() { pool.Close() })
		return pool
	}
	admin, name := open(config), "ba_test_"+strings.ToLower(rand.Text())
	if _, err := admin.ExecContext(t.Context(), "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.ExecContext(context.WithoutCancel(t.Context()), "DROP DATABASE "+name); err != nil {
			t.Error(err)
		}
	})
	config = config.Clone()
	config.DBName = name
	return open(config)
}

func newMongo(t *testing.T) *mongo.Database {
	t.Helper()
	client, err := mongo.Connect(options.Client().ApplyURI(variable(t, "BETTERAUTH_TEST_MONGODB")))
	if err != nil {
		t.Fatal(err)
	}
	d := client.Database("ba_test_" + strings.ToLower(rand.Text()))
	t.Cleanup(func() {
		ctx := context.WithoutCancel(t.Context())
		if err := d.Drop(ctx); err != nil {
			t.Error(err)
		}
		if err := client.Disconnect(ctx); err != nil {
			t.Error(err)
		}
	})
	return d
}

func newMSSQL(t *testing.T) *sql.DB {
	t.Helper()
	dsn := variable(t, "BETTERAUTH_TEST_MSSQL")
	open := func(dsn string) *sql.DB {
		pool, err := sql.Open("sqlserver", dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pool.Close() })
		return pool
	}
	admin, name := open(dsn), "ba_test_"+strings.ToLower(rand.Text())
	if _, err := admin.ExecContext(t.Context(), "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.ExecContext(context.WithoutCancel(t.Context()), "ALTER DATABASE "+name+" SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE "+name); err != nil {
			t.Error(err)
		}
	})
	return open(strings.Replace(dsn, "database=master", "database="+name, 1))
}
