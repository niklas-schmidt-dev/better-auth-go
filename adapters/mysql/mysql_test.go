package mysql_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	driver "github.com/go-sql-driver/mysql"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/internal/sqldbtest"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mysql"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/db/dbtest"
)

// newDB returns a pool for a new, empty database.
func newDB(tb testing.TB, configure func(*driver.Config)) *sql.DB {
	tb.Helper()
	config := newDatabase(tb)
	if configure != nil {
		configure(config)
	}
	return open(tb, config)
}

func newDatabase(tb testing.TB) *driver.Config {
	tb.Helper()
	config, err := driver.ParseDSN(sqldbtest.DSN(tb, "BETTERAUTH_TEST_MYSQL"))
	if err != nil {
		tb.Fatal(err)
	}
	config.MultiStatements = false
	admin := open(tb, config)
	admin.SetMaxIdleConns(0) // it is needed again at the end only
	name := sqldbtest.Name()
	if _, err := admin.ExecContext(tb.Context(), "CREATE DATABASE "+name); err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() {
		if _, err := admin.ExecContext(context.WithoutCancel(tb.Context()), "DROP DATABASE "+name); err != nil {
			tb.Error(err)
		}
	})
	config = config.Clone()
	config.DBName = name
	return config
}

func open(tb testing.TB, config *driver.Config) *sql.DB {
	tb.Helper()
	connector, err := driver.NewConnector(config)
	if err != nil {
		tb.Fatal(err)
	}
	pool := sql.OpenDB(connector)
	pool.SetMaxOpenConns(8)
	tb.Cleanup(func() { pool.Close() })
	return pool
}

func TestConformance(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		configure func(*driver.Config)
		opts      mysql.Options
	}{
		"defaults":    {func(c *driver.Config) { c.ParseTime = false }, mysql.Options{}},
		"parseTime":   {func(c *driver.Config) { c.ParseTime = true }, mysql.Options{PreparedStatements: -1}},
		"interpolate": {func(c *driver.Config) { c.InterpolateParams, c.ClientFoundRows = true, true }, mysql.Options{FoundRows: true}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			open := func(t *testing.T, schema db.Schema, ids db.IDs) db.Driver {
				return sqldbtest.Open(t, mysql.New(newDB(t, tt.configure), tt.opts), schema, ids)
			}
			t.Run("Driver", func(t *testing.T) { dbtest.TestDriver(t, open) })
			t.Run("Conn", func(t *testing.T) { dbtest.TestConn(t, open) })
		})
	}
}

func TestQueries(t *testing.T) {
	t.Parallel()
	sqldbtest.TestQueries(t, mysql.New(newDB(t, nil), mysql.Options{}))
}

func TestPool(t *testing.T) { // not parallel: it counts goroutines
	config := newDatabase(t)
	sqldbtest.TestPool(t, func(t *testing.T, conns int) sqldbtest.Pool {
		pool := open(t, config)
		pool.SetMaxOpenConns(conns)
		if _, err := pool.ExecContext(t.Context(), "DROP TABLE IF EXISTS badge, login, app_people"); err != nil {
			t.Fatal(err)
		}
		return sqldbtest.SQLPool(pool, mysql.New(pool, mysql.Options{}))
	})
}

func TestSchemaChange(t *testing.T) {
	t.Parallel()
	for name, interpolate := range map[string]bool{"defaults": false, "interpolate": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pool := newDB(t, func(c *driver.Config) { c.InterpolateParams = interpolate })
			sqldbtest.TestSchemaChange(t, sqldbtest.Database{Opener: mysql.New(pool, mysql.Options{}), Exec: sqldbtest.Exec(pool)},
				[]string{"ALTER TABLE thing ADD COLUMN extra text"},
				[]string{"ALTER TABLE thing MODIFY amount bigint, MODIFY label varchar(500)"},
				[]string{"DROP TABLE thing", "CREATE TABLE thing (amount varchar(20), extra text, label varchar(20), id varchar(36) primary key)"},
			)
		})
	}
}

func TestMigrations(t *testing.T) {
	t.Parallel()
	sqldbtest.TestMigrations(t, "mysql", func(t *testing.T) sqldbtest.Database {
		pool := newDB(t, nil)
		return sqldbtest.Database{Opener: mysql.New(pool, mysql.Options{}), Exec: sqldbtest.Exec(pool)}
	})
}

func ticket(kind db.Kind) *db.Table {
	return &db.Table{Key: "ticket", Name: "ticket", Columns: []*db.Column{
		{Name: "id", Kind: kind},
		{Name: "label", Kind: db.KindString},
		{Name: "code", Kind: db.KindString, Nullable: true, Unique: true},
		{Name: "at", Kind: db.KindTime, Nullable: true},
	}}
}

func openTable(t *testing.T, pool *sql.DB, table *db.Table, ids db.IDs) db.Driver {
	t.Helper()
	d, err := mysql.New(pool, mysql.Options{}).Open(t.Context(), db.OpenOptions{Schema: db.Schema{table}, IDs: ids})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// insert stores a row and returns the row that the driver reads back.
func insert(ctx context.Context, d db.Driver, table *db.Table, values map[string]any) (map[string]any, error) {
	q := &db.Insert{Table: table, Returning: table.Columns}
	for _, c := range table.Columns {
		if v, ok := values[c.Name]; ok {
			q.Values = append(q.Values, db.Assign{Column: c, Value: v})
		}
	}
	rows, err := d.Insert(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	rows.Next()
	var (
		id   any
		text string
		num  int64
		out  = map[string]any{}
		l    string
		code *string
		at   *time.Time
	)
	if id = &text; table.Columns[0].Kind == db.KindInt {
		id = &num
	}
	if err := rows.Scan(id, &l, &code, &at); err != nil {
		return nil, err
	}
	out["label"], out["at"] = l, at
	if out["id"] = text; table.Columns[0].Kind == db.KindInt {
		out["id"] = num
	}
	return out, nil
}

func count(t *testing.T, pool *sql.DB) (n int) {
	t.Helper()
	if err := pool.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM ticket").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestSerialIDs reads the generated id from the insert itself, since
// LAST_INSERT_ID() belongs to a connection.
func TestSerialIDs(t *testing.T) {
	t.Parallel()
	pool := newDB(t, nil)
	table := ticket(db.KindInt)
	create := func(id string) {
		t.Helper()
		if _, err := pool.ExecContext(t.Context(), "CREATE TABLE ticket (id "+id+" PRIMARY KEY, label varchar(191) NOT NULL, code varchar(191) UNIQUE, at datetime(3))"); err != nil {
			t.Fatal(err)
		}
	}

	create("bigint AUTO_INCREMENT")
	d := openTable(t, pool, table, db.SerialIDs)
	// The next id does not fit a float64.
	const next = int64(1)<<53 + 1
	if _, err := pool.ExecContext(t.Context(), "INSERT INTO ticket (id, label) VALUES (?, 'x')", next-1); err != nil {
		t.Fatal(err)
	}
	got, err := insert(t.Context(), d, table, map[string]any{"label": "same"})
	if err != nil || got["id"] != next || got["label"] != "same" {
		t.Errorf("got %v, %v", got, err)
	}

	// Without AUTO_INCREMENT the row cannot be identified. It must not stay
	// behind, or a retry would fail for another reason.
	if _, err := pool.ExecContext(t.Context(), "DROP TABLE ticket"); err != nil {
		t.Fatal(err)
	}
	create("bigint unsigned DEFAULT (UUID_SHORT())")
	for range 2 {
		if _, err := insert(t.Context(), d, table, map[string]any{"label": "x", "code": "c"}); err == nil || !strings.Contains(err.Error(), "AUTO_INCREMENT") {
			t.Errorf("got %v", err)
		}
	}
	if n := count(t, pool); n != 0 {
		t.Errorf("%d rows were left", n)
	}
}

// TestDatabaseIDs finds rows whose id only the database knows.
func TestDatabaseIDs(t *testing.T) {
	t.Parallel()
	pool := newDB(t, nil)
	table := ticket(db.KindString)
	if _, err := pool.ExecContext(t.Context(), "CREATE TABLE ticket (id varchar(36) PRIMARY KEY DEFAULT (UUID()), label varchar(191) NOT NULL, code varchar(191) UNIQUE, at datetime(3))"); err != nil {
		t.Fatal(err)
	}
	d := openTable(t, pool, table, db.DatabaseIDs)
	for _, values := range []map[string]any{
		{"label": "a", "code": "c1"},
		{"label": "a", "code": "c2"},           // found by its unique column
		{"label": "b", "code": nil, "at": nil}, // found by all of its values
	} {
		got, err := insert(t.Context(), d, table, values)
		if err != nil || got["label"] != values["label"] || len(got["id"].(string)) != 36 {
			t.Errorf("%v: got %v, %v", values, got, err)
		}
	}
	if _, err := insert(t.Context(), d, table, map[string]any{"label": "b"}); err == nil || !strings.Contains(err.Error(), "cannot identify") {
		t.Errorf("a row that equals another: %v", err)
	}
	if n := count(t, pool); n != 3 {
		t.Errorf("%d rows, want 3", n)
	}
}

// TestStoredPrecision returns what the column holds, not what was written.
func TestStoredPrecision(t *testing.T) {
	t.Parallel()
	pool := newDB(t, nil)
	table := ticket(db.KindString)
	if _, err := pool.ExecContext(t.Context(), "CREATE TABLE ticket (id varchar(36) PRIMARY KEY, label varchar(191) NOT NULL, code varchar(191) UNIQUE, at datetime(0))"); err != nil {
		t.Fatal(err)
	}
	d := openTable(t, pool, table, db.RandomIDs)
	at := time.Date(2024, 1, 1, 0, 0, 0, 600_000_000, time.UTC)
	got, err := insert(t.Context(), d, table, map[string]any{"id": "1", "label": "x", "at": at})
	if err != nil || !got["at"].(*time.Time).Equal(at.Round(time.Second)) {
		t.Errorf("got %v, %v", got, err)
	}
}

// TestDeadlockEndsTransaction checks that nothing is written after MySQL rolled
// a transaction back. The connection is in autocommit mode then.
func TestDeadlockEndsTransaction(t *testing.T) {
	t.Parallel()
	pool := newDB(t, nil)
	table := ticket(db.KindString)
	d := openTable(t, pool, table, db.RandomIDs)
	sqldbtest.Migrate(t, d)
	for _, id := range []string{"a", "b"} {
		if _, err := insert(t.Context(), d, table, map[string]any{"id": id, "label": "x"}); err != nil {
			t.Fatal(err)
		}
	}
	lock := func(tx db.Tx, id string) error {
		_, _, err := tx.Update(t.Context(), &db.Update{Table: table, One: true, Returning: table.Columns[:1],
			Set: []db.Assign{{Column: table.Columns[1], Value: "y"}}, Where: []db.Cond{{Column: table.Columns[0], Op: db.OpEq, Value: id}}})
		return err
	}
	var txs [2]db.Tx
	for i := range txs {
		tx, err := d.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.WithoutCancel(t.Context()))
		txs[i] = tx
		if err := lock(tx, []string{"a", "b"}[i]); err != nil {
			t.Fatal(err)
		}
	}
	other := make(chan error)
	go func() { other <- lock(txs[0], "b") }()
	errs := [2]error{1: lock(txs[1], "a")}
	errs[0] = <-other
	victims := 0
	for i, tx := range txs {
		_, err := insert(t.Context(), tx, table, map[string]any{"id": fmt.Sprint("later", i), "label": "x"})
		if errs[i] == nil {
			if err := errors.Join(err, tx.Rollback(t.Context())); err != nil {
				t.Error(err)
			}
			continue
		}
		victims++
		if !errors.Is(errs[i], db.ErrTxConflict) || !errors.Is(err, db.ErrTxConflict) || !errors.Is(tx.Commit(t.Context()), db.ErrTxConflict) {
			t.Errorf("deadlock: %v, next statement: %v", errs[i], err)
		}
	}
	if victims != 1 {
		t.Errorf("%d deadlock victims: %v", victims, errs)
	}
	if n := count(t, pool); n != 2 {
		t.Errorf("%d rows, want 2", n)
	}
}

func Benchmark(b *testing.B) {
	for name, interpolate := range map[string]bool{"defaults": false, "interpolate": true} {
		b.Run(name, func(b *testing.B) {
			sqldbtest.Benchmark(b, mysql.New(newDB(b, func(c *driver.Config) { c.InterpolateParams = interpolate }), mysql.Options{}))
		})
	}
}

// TestExistingIndexes judges tables that were not created by a migration.
func TestExistingIndexes(t *testing.T) {
	t.Parallel()
	subject := &db.Table{Key: "subject", Name: "subject", Columns: []*db.Column{
		{Name: "id", Kind: db.KindString}, {Name: "subject", Kind: db.KindString},
	}, Indexes: []db.Index{{Name: "subject_idx", Columns: []string{"subject"}}}}
	plan := func(t *testing.T, pool *sql.DB) (*db.Migration, error) {
		t.Helper()
		return openTable(t, pool, subject, db.RandomIDs).(db.Migrator).PlanMigration(t.Context())
	}
	exec := func(t *testing.T, pool *sql.DB, statement string) {
		t.Helper()
		if _, err := pool.ExecContext(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("size in bytes", func(t *testing.T) {
		t.Parallel()
		pool := newDB(t, nil)
		// 1000 characters fit the key in latin1, but not in utf8mb4.
		exec(t, pool, "CREATE TABLE subject (id varchar(191) PRIMARY KEY, subject varchar(1000) CHARACTER SET latin1 NOT NULL)")
		m, err := plan(t, pool)
		if err != nil || len(m.Statements) != 1 || m.Statements[0] != "create index `subject_idx` on `subject` (`subject`)" {
			t.Fatalf("got %v, %v", m, err)
		}
		if err := m.Apply(t.Context()); err != nil {
			t.Error(err)
		}
		exec(t, pool, "DROP TABLE subject")
		exec(t, pool, "CREATE TABLE subject (id varchar(191) PRIMARY KEY, subject varchar(1000) CHARACTER SET utf8mb4 NOT NULL)")
		if _, err := plan(t, pool); err == nil || !strings.Contains(err.Error(), "3072-byte index key limit") {
			t.Errorf("got %v", err)
		}
	})

	t.Run("disabled", func(t *testing.T) {
		t.Parallel()
		pool := newDB(t, nil)
		exec(t, pool, "CREATE TABLE subject (id varchar(191) PRIMARY KEY, subject varchar(191) NOT NULL, INDEX subject_idx (subject)) ENGINE=MyISAM")
		if m, err := plan(t, pool); err != nil || len(m.Statements) > 0 {
			t.Errorf("got %v, %v", m, err)
		}
		exec(t, pool, "ALTER TABLE subject DISABLE KEYS")
		if _, err := plan(t, pool); err == nil || !strings.Contains(err.Error(), "does not match") {
			t.Errorf("got %v", err)
		}
	})
}
