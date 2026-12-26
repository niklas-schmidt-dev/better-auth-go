package mssql_test

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"slices"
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
	return open(tb, newDatabase(tb, collate))
}

func newDatabase(tb testing.TB, collate string) *url.URL {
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
	pool.SetMaxIdleConns(0) // it is needed at the end only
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
	return dsn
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
		return sqldbtest.Open(t, mssql.New(newDB(t, utf8), mssql.Options{}), schema, ids)
	}
	t.Run("Driver", func(t *testing.T) { dbtest.TestDriver(t, open) })
	t.Run("Conn", func(t *testing.T) { dbtest.TestConn(t, open) })
}

func TestQueries(t *testing.T) {
	t.Parallel()
	sqldbtest.TestQueries(t, mssql.New(newDB(t, ""), mssql.Options{}))
}

func TestPool(t *testing.T) { // not parallel: it counts goroutines
	dsn := newDatabase(t, utf8)
	sqldbtest.TestPool(t, func(t *testing.T, conns int) sqldbtest.Pool {
		pool := open(t, dsn)
		pool.SetMaxOpenConns(conns)
		if _, err := pool.ExecContext(t.Context(), empty); err != nil {
			t.Fatal(err)
		}
		return sqldbtest.SQLPool(pool, mssql.New(pool, mssql.Options{}))
	})
}

func TestSchemaChange(t *testing.T) {
	t.Parallel()
	pool := newDB(t, utf8)
	sqldbtest.TestSchemaChange(t, sqldbtest.Database{Opener: mssql.New(pool, mssql.Options{}), Exec: sqldbtest.Exec(pool)},
		[]string{"ALTER TABLE thing ADD extra varchar(20)"},
		[]string{"ALTER TABLE thing ALTER COLUMN amount bigint"},
		[]string{"DROP TABLE thing", "CREATE TABLE thing (extra varchar(20), amount int, label varchar(200), id varchar(36) primary key)"},
	)
}

func TestMigrations(t *testing.T) {
	t.Parallel()
	sqldbtest.TestMigrations(t, "mssql", func(t *testing.T) sqldbtest.Database {
		pool := newDB(t, "")
		return sqldbtest.Database{Opener: mssql.New(pool, mssql.Options{}), Exec: sqldbtest.Exec(pool)}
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
	d := sqldbtest.Open(t, mssql.New(newDB(t, " COLLATE SQL_Latin1_General_CP1_CI_AS"), mssql.Options{}), db.Schema{table}, db.RandomIDs)
	if _, err := d.Insert(t.Context(), &db.Insert{Table: table, Values: []db.Assign{{Column: table.Columns[0], Value: "1"}, {Column: table.Columns[1], Value: "??@x"}}}); err != nil {
		t.Fatal(err)
	}
	for value, want := range map[string]int64{"??@x": 1, "日本@x": 0, "é": 0} {
		for _, op := range []db.Cond{
			{Column: table.Columns[1], Op: db.OpEq, Value: value},
			{Column: table.Columns[1], Op: db.OpIn, Value: []any{value}},
			{Column: table.Columns[1], Op: db.OpIn, Value: longList(value)},
		} {
			if n, err := d.Count(t.Context(), table, []db.Cond{op}); err != nil || n != want {
				t.Errorf("%s: %d, %v", value, n, err)
			}
		}
	}
}

// longList returns a list with more values than a statement may have arguments.
func longList(last any) []any { return append(slices.Repeat([]any{"filler"}, 2500), last) }

// TestListCollation compares a list by the collation of the column and not by that
// of the database.
func TestListCollation(t *testing.T) {
	t.Parallel()
	pool := newDB(t, " COLLATE SQL_Latin1_General_CP1_CI_AS")
	if _, err := pool.ExecContext(t.Context(), `CREATE TABLE "user" (id varchar(36) PRIMARY KEY, name varchar(255) COLLATE Latin1_General_BIN2, plain varchar(255));
		INSERT INTO "user" VALUES ('1', 'Ada', 'Ada')`); err != nil {
		t.Fatal(err)
	}
	table := name()
	table.Columns = append(table.Columns, &db.Column{Name: "plain", Kind: db.KindString})
	d := sqldbtest.Open(t, mssql.New(pool, mssql.Options{}), db.Schema{table}, db.RandomIDs)
	for _, tt := range []struct {
		column, value string
		want          int64
	}{{"name", "Ada", 1}, {"name", "ada", 0}, {"plain", "ada", 1}, {"name", "Åda", 0}} {
		for _, list := range [][]any{{tt.value}, longList(tt.value)} {
			if n, err := d.Count(t.Context(), table, []db.Cond{{Column: table.Column(tt.column), Op: db.OpIn, Value: list}}); err != nil || n != tt.want {
				t.Errorf("%s in a list of %d with %s: %d, %v", tt.column, len(list), tt.value, n, err)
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
	d := sqldbtest.Open(t, mssql.New(pool, mssql.Options{}), db.Schema{table}, db.RandomIDs)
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

// TestDeleteSession has tokens that refer to their user and to a session, which
// SQL Server does not accept as two cascades. Both deletions have to work.
func TestDeleteSession(t *testing.T) {
	t.Parallel()
	column := func(name, table string, action db.OnDelete) *db.Column {
		return &db.Column{Name: name, Kind: db.KindString, Nullable: true, Ref: &db.Reference{Table: table, Column: "id", OnDelete: action}}
	}
	id := &db.Column{Name: "id", Kind: db.KindString}
	user := &db.Table{Key: "user", Name: "user", Columns: []*db.Column{id}}
	session := &db.Table{Key: "session", Name: "session", Columns: []*db.Column{id, column("userId", "user", db.Cascade)}}
	token := &db.Table{Key: "token", Name: "token", Columns: []*db.Column{id, column("userId", "user", db.Cascade), column("sessionId", "session", db.SetNull)}}
	d := sqldbtest.Open(t, mssql.New(newDB(t, ""), mssql.Options{}), db.Schema{user, session, token}, db.RandomIDs)
	for _, table := range []*db.Table{user, session, token} {
		values := make([]db.Assign, len(table.Columns))
		for i, c := range table.Columns {
			values[i] = db.Assign{Column: c, Value: "1"}
		}
		if _, err := d.Insert(t.Context(), &db.Insert{Table: table, Values: values}); err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range []struct {
		table  *db.Table
		tokens int64 // left
	}{{session, 1}, {user, 0}} {
		if _, n, err := d.Delete(t.Context(), &db.Delete{Table: step.table, Where: []db.Cond{{Column: id, Op: db.OpEq, Value: "1"}}}); n != 1 || err != nil {
			t.Fatalf("%s: %d rows, %v", step.table.Key, n, err)
		}
		if n, err := d.Count(t.Context(), token, nil); n != step.tokens || err != nil {
			t.Errorf("%d tokens after the deletion in %s, %v", n, step.table.Key, err)
		}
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
	d := sqldbtest.Open(t, mssql.New(pool, mssql.Options{}), db.Schema{table}, db.RandomIDs)
	if again := sqldbtest.Migrate(t, d); len(again) > 0 {
		t.Errorf("second plan %q", again)
	}
}

func Benchmark(b *testing.B) {
	sqldbtest.Benchmark(b, mssql.New(newDB(b, ""), mssql.Options{}))
}
