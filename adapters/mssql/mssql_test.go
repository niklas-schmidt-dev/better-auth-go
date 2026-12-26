package mssql_test

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	_ "github.com/microsoft/go-mssqldb"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/internal/sqldbtest"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mssql"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/db/dbtest"
)

const utf8 = " COLLATE Latin1_General_100_CI_AS_SC_UTF8"

// Creating a database takes seconds and locks the server's model database, so
// the tests hand a few of them around and empty them in between.
var databases = struct {
	sync.Mutex
	slots chan struct{}
	free  map[string][]string // by collation
	all   []string
}{slots: make(chan struct{}, 6), free: map[string][]string{}}

func TestMain(m *testing.M) {
	code := m.Run()
	if dsn := os.Getenv("BETTERAUTH_TEST_MSSQL"); dsn != "" && len(databases.all) > 0 {
		admin, err := sql.Open("sqlserver", dsn)
		for _, name := range databases.all {
			if err == nil {
				_, err = admin.Exec("ALTER DATABASE " + name + " SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE " + name)
			}
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "dropping test databases:", err)
			code = 1
		}
	}
	os.Exit(code)
}

// newDB returns a pool for an empty database that no other test uses.
func newDB(tb testing.TB, collate string) *sql.DB {
	tb.Helper()
	dsn, err := url.Parse(sqldbtest.DSN(tb, "BETTERAUTH_TEST_MSSQL"))
	if err != nil {
		tb.Fatal(err)
	}
	databases.slots <- struct{}{}
	tb.Cleanup(func() { <-databases.slots })
	name := acquire(tb, dsn, collate)
	q := dsn.Query()
	q.Set("database", name)
	dsn.RawQuery = q.Encode()
	pool := open(tb, dsn)
	tb.Cleanup(func() {
		// A database that cannot be emptied is not used again.
		if _, err := pool.ExecContext(context.WithoutCancel(tb.Context()), empty); err != nil {
			tb.Error(err)
			return
		}
		databases.Lock()
		defer databases.Unlock()
		databases.free[collate] = append(databases.free[collate], name)
	})
	return pool
}

func acquire(tb testing.TB, dsn *url.URL, collate string) string {
	tb.Helper()
	databases.Lock()
	defer databases.Unlock()
	if free := databases.free[collate]; len(free) > 0 {
		databases.free[collate] = free[:len(free)-1]
		return free[len(free)-1]
	}
	name := sqldbtest.Name()
	if _, err := open(tb, dsn).ExecContext(tb.Context(), "CREATE DATABASE "+name+collate); err != nil {
		tb.Fatal(err)
	}
	databases.all = append(databases.all, name)
	return name
}

// empty drops every foreign key, table and schema the tests created.
const empty = `DECLARE @s nvarchar(max) = N'';
SELECT @s += N'ALTER TABLE ' + QUOTENAME(OBJECT_SCHEMA_NAME(parent_object_id)) + N'.' + QUOTENAME(OBJECT_NAME(parent_object_id)) + N' DROP CONSTRAINT ' + QUOTENAME(name) + N';' FROM sys.foreign_keys;
SELECT @s += N'DROP TABLE ' + QUOTENAME(SCHEMA_NAME(schema_id)) + N'.' + QUOTENAME(name) + N';' FROM sys.tables;
SELECT @s += N'DROP SCHEMA ' + QUOTENAME(name) + N';' FROM sys.schemas WHERE schema_id > 4 AND schema_id < 16384;
EXEC sp_executesql @s;`

func open(tb testing.TB, dsn *url.URL) *sql.DB {
	tb.Helper()
	pool, err := sql.Open("sqlserver", dsn.String())
	if err != nil {
		tb.Fatal(err)
	}
	pool.SetMaxOpenConns(8)
	tb.Cleanup(func() { pool.Close() })
	return pool
}

func TestConformance(t *testing.T) {
	t.Parallel()
	open := func(t *testing.T, schema db.Schema, ids db.IDs) db.Driver {
		return sqldbtest.Open(t, mssql.New(newDB(t, utf8)), schema, ids)
	}
	t.Run("Driver", func(t *testing.T) { dbtest.TestDriver(t, open) })
	t.Run("Conn", func(t *testing.T) { dbtest.TestConn(t, open) })
}

func TestQueries(t *testing.T) {
	t.Parallel()
	sqldbtest.TestQueries(t, mssql.New(newDB(t, "")))
}

func TestMigrations(t *testing.T) {
	t.Parallel()
	sqldbtest.TestMigrations(t, "mssql", func(t *testing.T) sqldbtest.Database {
		pool := newDB(t, "")
		return sqldbtest.Database{Opener: mssql.New(pool), Exec: sqldbtest.Exec(pool)}
	})
}

func name() *db.Table {
	return &db.Table{Key: "user", Name: "user", Columns: []*db.Column{
		{Name: "id", Kind: db.KindString}, {Name: "name", Kind: db.KindString, Sortable: true},
	}}
}

// TestCodePage compares text that a varchar column cannot hold. Converting the
// argument to varchar would turn it into question marks and match other rows.
func TestCodePage(t *testing.T) {
	t.Parallel()
	table := name()
	d := sqldbtest.Open(t, mssql.New(newDB(t, " COLLATE SQL_Latin1_General_CP1_CI_AS")), db.Schema{table}, db.RandomIDs)
	if _, err := d.Insert(t.Context(), &db.Insert{Table: table, Values: []db.Assign{{Column: table.Columns[0], Value: "1"}, {Column: table.Columns[1], Value: "??@x"}}}); err != nil {
		t.Fatal(err)
	}
	for value, want := range map[string]int64{"??@x": 1, "日本@x": 0, "é": 0} {
		for _, op := range []db.Cond{{Column: table.Columns[1], Op: db.OpEq, Value: value}, {Column: table.Columns[1], Op: db.OpIn, Value: []any{value}}} {
			if n, err := d.Count(t.Context(), table, []db.Cond{op}); err != nil || n != want {
				t.Errorf("%s: %d, %v", value, n, err)
			}
		}
	}
}

// TestIndexSeek keeps lookups from scanning the table. The driver sends text as
// nvarchar, and comparing a varchar column with that prevents a seek.
func TestIndexSeek(t *testing.T) {
	t.Parallel()
	pool := newDB(t, " COLLATE SQL_Latin1_General_CP1_CI_AS")
	table := name()
	d := sqldbtest.Open(t, mssql.New(pool), db.Schema{table}, db.RandomIDs)
	if _, err := d.Count(t.Context(), table, []db.Cond{{Column: table.Columns[0], Op: db.OpEq, Value: "marker"}}); err != nil {
		t.Fatal(err)
	}
	var plan string
	err := pool.QueryRowContext(t.Context(), `SELECT TOP (1) CAST(p.query_plan AS nvarchar(max))
		FROM sys.dm_exec_query_stats AS s
		CROSS APPLY sys.dm_exec_sql_text(s.sql_handle) AS q
		CROSS APPLY sys.dm_exec_query_plan(s.plan_handle) AS p
		WHERE q.text LIKE '%SELECT COUNT(*) FROM "user" WHERE "id"%' AND q.text NOT LIKE '%dm_exec%' AND p.dbid = DB_ID()`).Scan(&plan)
	if err != nil {
		t.Skipf("no cached plan: %v", err)
	}
	if !strings.Contains(plan, `PhysicalOp="Clustered Index Seek"`) || strings.Contains(plan, "CONVERT_IMPLICIT(nvarchar") {
		t.Errorf("the lookup by id does not seek: %s", plan)
	}
}

// TestOtherSchema ignores tables and indexes of the same name in a schema that
// is not the default one.
func TestOtherSchema(t *testing.T) {
	t.Parallel()
	pool := newDB(t, "")
	for _, s := range []string{
		"CREATE SCHEMA shadow",
		`CREATE TABLE shadow."user" (id varchar(36) NOT NULL, name varchar(max) NOT NULL, other varchar(255) NOT NULL)`,
		`CREATE INDEX user_name_uidx ON shadow."user" (other)`,
	} {
		if _, err := pool.ExecContext(t.Context(), s); err != nil {
			t.Fatal(err)
		}
	}
	table := name()
	table.Indexes = []db.Index{{Name: "user_name_uidx", Columns: []string{"name"}, Unique: true}}
	d := sqldbtest.Open(t, mssql.New(pool), db.Schema{table}, db.RandomIDs)
	if again := sqldbtest.Migrate(t, d); len(again) > 0 {
		t.Errorf("second plan %q", again)
	}
}

func Benchmark(b *testing.B) {
	sqldbtest.Benchmark(b, mssql.New(newDB(b, "")))
}
