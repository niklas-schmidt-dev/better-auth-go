package betterauthtest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgxpool"
	mssqldriver "github.com/microsoft/go-mssqldb"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	_ "modernc.org/sqlite" // driver "sqlite"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mongodb"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mssql"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mysql"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/postgres"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/sqlite"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// opener creates its database when it is opened first, so not at all if the
// configuration replaces it. Opening it again gives another server the same
// database.
type opener struct {
	create func(ctx context.Context) (db.Opener, error)
	mu     sync.Mutex
	opened db.Opener
}

func (o *opener) Open(ctx context.Context, opts db.OpenOptions) (db.Driver, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.opened == nil {
		created, err := o.create(ctx)
		if err != nil {
			return nil, err
		}
		o.opened = created
	}
	return o.opened.Open(ctx, opts)
}

// withoutSerialIDs skips tests with auto-incrementing ids. The database was
// chosen for all tests, and these cannot run on it.
type withoutSerialIDs struct {
	db.Opener
	tb testing.TB
}

func (o withoutSerialIDs) Open(ctx context.Context, opts db.OpenOptions) (db.Driver, error) {
	if opts.IDs.Serial() {
		o.tb.Helper()
		o.tb.Skip("this database has no auto-incrementing ids")
	}
	return o.Opener.Open(ctx, opts)
}

// servers are the databases that need a running server: the environment variable
// with its address, and a function that returns an empty database.
var servers = map[Database]struct {
	env    string
	create func(ctx context.Context, tb testing.TB, dsn string) (db.Opener, error)
}{
	Postgres: {"BETTERAUTH_TEST_POSTGRES", newPostgres},
	MySQL:    {"BETTERAUTH_TEST_MYSQL", newMySQL},
	MSSQL:    {"BETTERAUTH_TEST_MSSQL", newMSSQL},
	MongoDB:  {"BETTERAUTH_TEST_MONGODB", newMongoDB},
}

// openTestDatabase returns an empty database that is dropped after the test.
func openTestDatabase(tb testing.TB, name Database) db.Opener {
	tb.Helper()
	switch name {
	case "", SQLite:
		return &opener{create: func(context.Context) (db.Opener, error) {
			pool, err := sql.Open("sqlite", ":memory:")
			if err != nil {
				return nil, err
			}
			tb.Cleanup(func() { _ = pool.Close() })
			return sqlite.New(pool, sqlite.Options{}), nil
		}}
	case Memory:
		return memory.New()
	}
	server, ok := servers[name]
	if !ok {
		tb.Fatalf("unknown test database %q", name)
	}
	dsn := os.Getenv(server.env)
	if dsn == "" {
		tb.Skip(server.env + " is not set")
	}
	return &opener{create: func(ctx context.Context) (db.Opener, error) { return server.create(ctx, tb, dsn) }}
}

func testDatabaseName() string { return "ba_test_" + strings.ToLower(rand.Text()) }

// newPostgres uses a pool whose search_path is a new schema.
func newPostgres(ctx context.Context, tb testing.TB, dsn string) (db.Opener, error) {
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	schema := testDatabaseName()
	config.ConnConfig.RuntimeParams["search_path"] = schema
	config.MaxConns = 4
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, err
	}
	tb.Cleanup(func() {
		if _, err := pool.Exec(context.WithoutCancel(ctx), "DROP SCHEMA IF EXISTS "+schema+" CASCADE"); err != nil {
			tb.Error(err)
		}
		pool.Close()
	})
	_, err = pool.Exec(ctx, "CREATE SCHEMA "+schema)
	return postgres.New(pool, postgres.Options{}), err
}

// newMySQL creates a database.
func newMySQL(ctx context.Context, tb testing.TB, dsn string) (db.Opener, error) {
	config, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		return nil, err
	}
	config.InterpolateParams = true // one round trip per statement
	name := testDatabaseName()
	admin, err := mysqldriver.NewConnector(config)
	if err != nil {
		return nil, err
	}
	if err := execOnce(ctx, sql.OpenDB(admin), "CREATE DATABASE "+name); err != nil {
		return nil, err
	}
	config = config.Clone()
	config.DBName = name
	connector, err := mysqldriver.NewConnector(config)
	if err != nil {
		return nil, err
	}
	pool := sql.OpenDB(connector)
	pool.SetMaxOpenConns(4)
	tb.Cleanup(func() {
		_ = pool.Close()
		if err := execOnce(context.WithoutCancel(ctx), sql.OpenDB(admin), "DROP DATABASE "+name); err != nil {
			tb.Error(err)
		}
	})
	return mysql.New(pool, mysql.Options{}), nil
}

// newMSSQL takes one of the databases ba_test_1, ba_test_2 and so on and empties
// it. They stay on the server, since creating one takes seconds. An application
// lock says that a database is in use, and ends with the connection.
func newMSSQL(ctx context.Context, tb testing.TB, dsn string) (db.Opener, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		return nil, err
	}
	const (
		claim = `DECLARE @r int;
EXEC @r = sp_getapplock @Resource = @p1, @LockMode = 'Exclusive', @LockOwner = 'Session', @LockTimeout = 0;
SELECT @r`
		// The text columns are varchar, so names in other scripts need UTF-8.
		create = `IF DB_ID(@p1) IS NULL
BEGIN
	EXEC sp_getapplock @Resource = 'ba_test_create', @LockMode = 'Exclusive', @LockOwner = 'Session';
	EXEC('CREATE DATABASE ' + @p1 + ' COLLATE Latin1_General_100_CI_AS_SC_UTF8');
	EXEC('ALTER DATABASE ' + @p1 + ' SET READ_COMMITTED_SNAPSHOT ON, RECOVERY SIMPLE');
	EXEC('ALTER DATABASE ' + @p1 + ' MODIFY FILE (NAME = ' + @p1 + ', FILEGROWTH = 4MB)');
	EXEC('ALTER DATABASE ' + @p1 + ' MODIFY FILE (NAME = ' + @p1 + '_log, FILEGROWTH = 4MB)');
	EXEC sp_releaseapplock @Resource = 'ba_test_create', @LockOwner = 'Session';
END`
		empty = `DECLARE @s nvarchar(max) = N'';
SELECT @s += N'ALTER TABLE ' + QUOTENAME(OBJECT_NAME(parent_object_id)) + N' DROP CONSTRAINT ' + QUOTENAME(name) + N';' FROM sys.foreign_keys;
SELECT @s += N'DROP TABLE ' + QUOTENAME(name) + N';' FROM sys.tables;
EXEC sp_executesql @s`
	)
	server := openMSSQL(u)
	tb.Cleanup(func() { _ = server.Close() })
	conn, err := server.Conn(ctx)
	if err != nil {
		return nil, err
	}
	tb.Cleanup(func() { _ = conn.Close() })
	name := ""
	for i, result := 1, -1; result < 0; i++ {
		name = fmt.Sprint("ba_test_", i)
		if err := conn.QueryRowContext(ctx, claim, name).Scan(&result); err != nil {
			return nil, err
		}
	}
	if _, err := conn.ExecContext(ctx, create, name); err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("database", name)
	u.RawQuery = q.Encode()
	pool := openMSSQL(u)
	pool.SetMaxOpenConns(4)
	tb.Cleanup(func() { _ = pool.Close() })
	_, err = pool.ExecContext(ctx, empty)
	return mssql.New(pool, mssql.Options{}), err
}

func openMSSQL(u *url.URL) *sql.DB {
	connector, err := mssqldriver.NewConnector(u.String())
	if err != nil {
		panic(err) // the URL has been parsed
	}
	return sql.OpenDB(connector)
}

// newMongoDB uses a database that exists once something is written to it.
func newMongoDB(ctx context.Context, tb testing.TB, uri string) (db.Opener, error) {
	// The monitor would keep the clock of a testing/synctest bubble busy.
	client, err := mongo.Connect(options.Client().ApplyURI(uri).
		SetServerMonitoringMode("poll").SetHeartbeatInterval(1e4 * time.Hour).SetMaxPoolSize(8))
	if err != nil {
		return nil, err
	}
	database := client.Database(testDatabaseName())
	tb.Cleanup(func() {
		ctx := context.WithoutCancel(ctx)
		if err := database.Drop(ctx); err != nil {
			tb.Error(err)
		}
		if err := client.Disconnect(ctx); err != nil {
			tb.Error(err)
		}
	})
	return mongodb.New(database, mongodb.Options{}), nil
}

// execOnce runs the statements and closes the pool.
func execOnce(ctx context.Context, pool *sql.DB, statements ...string) error {
	defer pool.Close()
	pool.SetMaxOpenConns(1)
	for _, s := range statements {
		if _, err := pool.ExecContext(ctx, s); err != nil {
			return err
		}
	}
	return nil
}
