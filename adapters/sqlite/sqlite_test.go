package sqlite_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/internal/sqldbtest"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/sqlite"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/db/dbtest"
)

func open(tb testing.TB, dsn string) *sql.DB {
	tb.Helper()
	pool, err := sql.Open("sqlite", dsn)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { pool.Close() })
	return pool
}

func file(tb testing.TB, params string) *sql.DB {
	tb.Helper()
	return open(tb, "file:"+filepath.Join(tb.TempDir(), "auth.db")+params)
}

func TestConformance(t *testing.T) {
	t.Parallel()
	for name, pool := range map[string]func(t *testing.T) *sql.DB{
		"memory": func(t *testing.T) *sql.DB { return open(t, ":memory:") },
		"file":   func(t *testing.T) *sql.DB { return file(t, "") },
		"wal":    func(t *testing.T) *sql.DB { return file(t, "?_pragma=journal_mode(wal)&_pragma=foreign_keys(1)") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			open := func(t *testing.T, schema db.Schema, ids db.IDs) db.Driver {
				return sqldbtest.Open(t, sqlite.New(pool(t), sqlite.Options{}), schema, ids)
			}
			t.Run("Driver", func(t *testing.T) { dbtest.TestDriver(t, open) })
			t.Run("Conn", func(t *testing.T) { dbtest.TestConn(t, open) })
		})
	}
}

func TestQueries(t *testing.T) {
	t.Parallel()
	sqldbtest.TestQueries(t, sqlite.New(file(t, ""), sqlite.Options{}))
}

func TestPool(t *testing.T) { // not parallel: it counts goroutines
	for name, dsn := range map[string]string{
		"memory": ":memory:",
		"file":   "file:" + filepath.Join(t.TempDir(), "a.db"),
		"wal":    "file:" + filepath.Join(t.TempDir(), "b.db") + "?_pragma=journal_mode(wal)&_pragma=foreign_keys(1)",
	} {
		t.Run(name, func(t *testing.T) {
			sqldbtest.TestPool(t, func(t *testing.T, conns int) sqldbtest.Pool {
				pool := open(t, dsn)
				pool.SetMaxOpenConns(conns)
				if _, err := pool.ExecContext(t.Context(), "DROP TABLE IF EXISTS badge; DROP TABLE IF EXISTS login; DROP TABLE IF EXISTS app_people"); err != nil {
					t.Fatal(err)
				}
				return sqldbtest.SQLPool(pool, sqlite.New(pool, sqlite.Options{}))
			})
		})
	}
}

func TestSchemaChange(t *testing.T) {
	t.Parallel()
	for name, params := range map[string]string{"foreign keys on": "?_pragma=journal_mode(wal)&_pragma=foreign_keys(1)", "off": ""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pool := file(t, params)
			sqldbtest.TestSchemaChange(t, sqldbtest.Database{Opener: sqlite.New(pool, sqlite.Options{}), Exec: sqldbtest.Exec(pool)},
				[]string{"ALTER TABLE thing ADD COLUMN extra text"},
				[]string{"CREATE INDEX thing_label ON thing (label)"},
				[]string{"DROP TABLE thing", "CREATE TABLE thing (amount text, extra text, label text, id text primary key)"},
			)
		})
	}
}

func TestMigrations(t *testing.T) {
	t.Parallel()
	sqldbtest.TestMigrations(t, "sqlite", func(t *testing.T) sqldbtest.Database {
		pool := open(t, ":memory:")
		return sqldbtest.Database{Opener: sqlite.New(pool, sqlite.Options{}), Exec: sqldbtest.Exec(pool)}
	})
}

func text(name string) *db.Column { return &db.Column{Name: name, Kind: db.KindString} }

func userSession() db.Schema {
	return db.Schema{
		{Key: "user", Name: "user", Columns: []*db.Column{text("id"), text("name")}},
		{Key: "session", Name: "session", Columns: []*db.Column{text("id"), {Name: "userId", Kind: db.KindString, Ref: &db.Reference{Table: "user", Column: "id"}}}},
	}
}

func insert(ctx context.Context, d db.Driver, t *db.Table, values ...string) error {
	q := &db.Insert{Table: t}
	for i, v := range values {
		q.Values = append(q.Values, db.Assign{Column: t.Columns[i], Value: v})
	}
	_, err := d.Insert(ctx, q)
	return err
}

// TestForeignKeys enforces references although SQLite does not by default, and
// leaves the connections as the application configured them.
func TestForeignKeys(t *testing.T) {
	t.Parallel()
	for name, params := range map[string]string{"off": "", "on": "?_pragma=foreign_keys(1)"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pool := file(t, params)
			schema := userSession()
			d := sqldbtest.Open(t, sqlite.New(pool, sqlite.Options{}), schema, db.RandomIDs)
			user, session := schema[0], schema[1]
			ctx := t.Context()
			if err := errors.Join(insert(ctx, d, user, "u", "Ada"), insert(ctx, d, session, "s1", "u")); err != nil {
				t.Fatal(err)
			}
			if err := insert(ctx, d, session, "s2", "nobody"); err == nil || errors.Is(err, db.ErrUnique) {
				t.Errorf("session of an unknown user: %v", err)
			}
			tx, err := d.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := insert(ctx, tx, session, "s2", "nobody"); err == nil {
				t.Error("session of an unknown user in a transaction")
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Error(err)
			}
			if _, _, err := d.Delete(ctx, &db.Delete{Table: user, Where: []db.Cond{{Column: user.Columns[0], Op: db.OpEq, Value: "u"}}}); err != nil {
				t.Fatal(err)
			}
			if n, err := d.Count(ctx, session, nil); err != nil || n != 0 {
				t.Errorf("%d sessions were left, %v", n, err)
			}

			var conns []*sql.Conn
			for range 4 {
				conn, err := pool.Conn(ctx)
				if err != nil {
					t.Fatal(err)
				}
				conns = append(conns, conn)
				var on bool
				if err := conn.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&on); err != nil || on != (name == "on") {
					t.Errorf("foreign_keys = %t, %v", on, err)
				}
			}
			for _, c := range conns {
				c.Close()
			}
		})
	}
}

// TestInMemory shares one connection, since another one would see an empty
// database.
func TestInMemory(t *testing.T) {
	t.Parallel()
	pool := open(t, ":memory:")
	schema := userSession()
	d := sqldbtest.Open(t, sqlite.New(pool, sqlite.Options{}), schema, db.RandomIDs)
	if n := pool.Stats().MaxOpenConnections; n != 1 {
		t.Errorf("%d connections", n)
	}
	for _, id := range []string{"a", "b"} {
		if err := insert(t.Context(), d, schema[0], id, "x"); err != nil {
			t.Fatal(err)
		}
	}
	// A statement inside the loop does not wait for the loop to end.
	rows, err := d.Select(t.Context(), &db.Select{Table: schema[0], Columns: schema[0].Columns[:1]})
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		if n, err := d.Count(t.Context(), schema[0], nil); err != nil || n != 2 {
			t.Errorf("%d, %v", n, err)
		}
		seen++
	}
	if seen != 2 {
		t.Errorf("%d rows", seen)
	}
}

// TestGeneratedPrimaryKey tells an integer primary key that SQLite fills from
// one that every insert has to set.
func TestGeneratedPrimaryKey(t *testing.T) {
	t.Parallel()
	for definition, generated := range map[string]bool{
		"seq INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, id TEXT NOT NULL UNIQUE":         true,
		"seq INTEGER PRIMARY KEY/**/AUTOINCREMENT NOT NULL, id TEXT":                      true,
		"seq INTEGER PRIMARY KEY NOT NULL, id TEXT":                                       true,
		`"sequence number" INTEGER PRIMARY KEY NOT NULL, id TEXT`:                         true,
		"seq INTEGER NOT NULL, id TEXT, PRIMARY KEY (seq DESC)":                           true,
		"seq INTEGER PRIMARY KEY DESC NOT NULL, id TEXT":                                  false,
		"seq INT PRIMARY KEY NOT NULL, id TEXT DEFAULT 'use AUTOINCREMENT'":               false,
		"seq INTEGER PRIMARY KEY, id TEXT DEFAULT 'use AUTOINCREMENT') WITHOUT ROWID --":  false,
		"seq INTEGER NOT NULL, other INTEGER NOT NULL, id TEXT, PRIMARY KEY (seq, other)": false,
	} {
		pool := open(t, ":memory:")
		if _, err := pool.ExecContext(t.Context(), "CREATE TABLE entries ("+definition+"\n)"); err != nil && !strings.Contains(definition, "ROWID") {
			t.Fatal(definition, err)
		} else if err != nil {
			if _, err := pool.ExecContext(t.Context(), "CREATE TABLE entries ("+strings.TrimSuffix(definition, " --")); err != nil {
				t.Fatal(definition, err)
			}
		}
		d, err := sqlite.New(pool, sqlite.Options{}).Open(t.Context(), db.OpenOptions{Schema: db.Schema{{Key: "e", Name: "entries", Columns: []*db.Column{text("id")}}}})
		if err != nil {
			t.Fatal(err)
		}
		found, err := d.(db.SchemaChecker).CheckSchema(t.Context())
		if err != nil || (len(found) == 0) != generated {
			t.Errorf("%s: %v, %v", definition, found, err)
		}
	}
}

// TestStoredValues checks how inserts and updates store types that SQLite does
// not have. Other servers read these rows.
func TestStoredValues(t *testing.T) {
	t.Parallel()
	pool := open(t, ":memory:")
	columns := []*db.Column{
		text("id"),
		{Name: "active", Kind: db.KindBool},
		{Name: "at", Kind: db.KindTime},
		{Name: "tags", Kind: db.KindStrings},
		{Name: "steps", Kind: db.KindInts},
		{Name: "meta", Kind: db.KindJSON},
	}
	table := &db.Table{Key: "item", Name: "item", Columns: columns}
	d := sqldbtest.Open(t, sqlite.New(pool, sqlite.Options{}), db.Schema{table}, db.RandomIDs)
	at := time.Date(2024, 2, 29, 23, 59, 58, 123_000_000, time.UTC)
	set := func(active bool, at time.Time, tags []string, steps []int64, meta any) []db.Assign {
		return []db.Assign{{Column: columns[1], Value: active}, {Column: columns[2], Value: at}, {Column: columns[3], Value: tags}, {Column: columns[4], Value: steps}, {Column: columns[5], Value: meta}}
	}
	check := func(step, want string) {
		t.Helper()
		var got string
		if err := pool.QueryRowContext(t.Context(), `SELECT concat_ws('|', active, typeof(active), at, typeof(at), tags, steps, meta, typeof(meta)) FROM item`).Scan(&got); err != nil || got != want {
			t.Errorf("%s: stored %s, %v, want %s", step, got, err, want)
		}
	}
	if _, err := d.Insert(t.Context(), &db.Insert{Table: table, Values: append(set(true, at, []string{"a", "b"}, []int64{6, 7}, map[string]any{"color": "blue"}), db.Assign{Column: columns[0], Value: "1"})}); err != nil {
		t.Fatal(err)
	}
	check("insert", `1|integer|2024-02-29T23:59:58.123Z|text|["a","b"]|[6,7]|{"color":"blue"}|text`)
	rows, _, err := d.Update(t.Context(), &db.Update{
		Table: table, One: true, Returning: columns[1:], Where: []db.Cond{{Column: columns[0], Op: db.OpEq, Value: "1"}},
		Set: set(false, at.Add(time.Hour), []string{}, []int64{1}, []any{true, nil}),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var (
		active bool
		later  time.Time
		tags   []string
		steps  []int64
		meta   any
	)
	if !rows.Next() {
		t.Fatal(rows.Err())
	}
	if err := rows.Scan(&active, &later, &tags, &steps, &meta); err != nil || active || !later.Equal(at.Add(time.Hour)) || tags == nil || len(steps) != 1 || !reflect.DeepEqual(meta, []any{true, nil}) {
		t.Errorf("returned %t %v %q %v %v, %v", active, later, tags, steps, meta, err)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	check("update", `0|integer|2024-03-01T00:59:58.123Z|text|[]|[1]|[true,null]|text`)
}

// TestForeignValues reads rows in the formats of other writers.
func TestForeignValues(t *testing.T) {
	t.Parallel()
	pool := open(t, ":memory:")
	columns := []*db.Column{
		text("id"),
		{Name: "at", Kind: db.KindTime},
		{Name: "active", Kind: db.KindBool},
		{Name: "tags", Kind: db.KindStrings},
	}
	if _, err := pool.ExecContext(t.Context(), `CREATE TABLE item (id text, at date, active integer, tags text);
		INSERT INTO item VALUES
			('1 upstream', '2024-02-29T23:59:58.123Z', 1, '["a","b"]'),
			('2 sqlite', '2024-02-29 23:59:58', 0, '[]'),
			('3 milliseconds', 1709251198123, 1, '["a"]')`); err != nil {
		t.Fatal(err)
	}
	table := &db.Table{Key: "item", Name: "item", Columns: columns}
	d, err := sqlite.New(pool, sqlite.Options{}).Open(t.Context(), db.OpenOptions{Schema: db.Schema{table}})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := d.Select(t.Context(), &db.Select{Table: table, Columns: columns, OrderBy: []db.Order{{Column: columns[0]}}})
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	want := time.Date(2024, 2, 29, 23, 59, 58, 123_000_000, time.UTC)
	for i, tt := range []struct {
		at     time.Time
		active bool
		tags   int
	}{{want, true, 2}, {want.Truncate(time.Second), false, 0}, {want, true, 1}} {
		var (
			id     string
			at     time.Time
			active bool
			tags   []string
		)
		if !rows.Next() {
			t.Fatal(rows.Err())
		}
		if err := rows.Scan(&id, &at, &active, &tags); err != nil || !at.Equal(tt.at) || active != tt.active || len(tags) != tt.tags || tags == nil {
			t.Errorf("row %d: %s %v %t %q, %v", i, id, at, active, tags, err)
		}
	}
}

func Benchmark(b *testing.B) {
	const wal = "?_pragma=journal_mode(wal)&_pragma=synchronous(normal)"
	b.Run("wal", func(b *testing.B) {
		sqldbtest.Benchmark(b, sqlite.New(file(b, wal+"&_pragma=foreign_keys(1)"), sqlite.Options{}))
	})
	b.Run("wal-toggle", func(b *testing.B) { sqldbtest.Benchmark(b, sqlite.New(file(b, wal), sqlite.Options{})) })
	b.Run("memory", func(b *testing.B) { sqldbtest.Benchmark(b, sqlite.New(open(b, ":memory:"), sqlite.Options{})) })
}
