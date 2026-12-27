package postgres_test

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/internal/sqldbtest"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/postgres"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

func exec(t *testing.T, pool *pgxpool.Pool, statements ...string) {
	t.Helper()
	for _, s := range statements {
		if _, err := pool.Exec(t.Context(), s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

func plan(t *testing.T, o db.Opener, schema db.Schema) (db.Driver, *db.Migration) {
	t.Helper()
	d, err := o.Open(t.Context(), db.OpenOptions{Schema: schema})
	if err != nil {
		t.Fatal(err)
	}
	m, err := d.(db.Migrator).PlanMigration(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return d, m
}

func check(t *testing.T, d db.Driver) []db.SchemaFinding {
	t.Helper()
	found, err := d.(db.SchemaChecker).CheckSchema(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// tablesIn returns the names of the tables in a schema.
func tablesIn(t *testing.T, pool *pgxpool.Pool, schema string) []string {
	t.Helper()
	rows, err := pool.Query(t.Context(), "SELECT table_name::text FROM information_schema.tables WHERE table_schema = $1 ORDER BY 1", schema)
	if err != nil {
		t.Fatal(err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return names
}

func TestSearchPath(t *testing.T) {
	t.Parallel()
	schema := sqldbtest.Schema(db.RandomIDs, false)

	t.Run("migration", func(t *testing.T) {
		t.Parallel()
		// Another schema later in the path has a user table of its own.
		pool, other := newPool(t), sqldbtest.Name()
		t.Cleanup(func() { dropSchema(t, pool, other) })
		var own string
		if err := pool.QueryRow(t.Context(), "SELECT current_schema()").Scan(&own); err != nil {
			t.Fatal(err)
		}
		exec(t, pool, "CREATE SCHEMA "+other, "CREATE TABLE "+other+`."user" (id serial PRIMARY KEY, email varchar(255) NOT NULL)`)
		config := pool.Config()
		config.ConnConfig.RuntimeParams["search_path"] = own + ", " + other
		both, err := pgxpool.NewWithConfig(t.Context(), config)
		if err != nil {
			t.Fatal(err)
		}
		defer both.Close()
		_, m := plan(t, postgres.New(both, postgres.Options{}), schema)
		if !strings.HasPrefix(m.Statements[0], `create table "user"`) {
			t.Errorf("the table of the other schema was taken for our own: %q", m.Statements[0])
		}
		if err := m.Apply(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := tablesIn(t, pool, own); !slices.Equal(got, []string{"accounts", "audit_log", "project", "rateLimit", "session", "user", "verification"}) {
			t.Errorf("tables %q", got)
		}
		if got := tablesIn(t, pool, other); !slices.Equal(got, []string{"user"}) {
			t.Errorf("other schema has %q", got)
		}
	})

	t.Run("empty", func(t *testing.T) {
		t.Parallel()
		pool := newPool(t)
		config := pool.Config()
		config.ConnConfig.RuntimeParams["search_path"] = ""
		empty, err := pgxpool.NewWithConfig(t.Context(), config)
		if err != nil {
			t.Fatal(err)
		}
		defer empty.Close()
		// Falls back to the public schema instead of failing.
		_, m := plan(t, postgres.New(empty, postgres.Options{}), db.Schema{{Name: sqldbtest.Name(), Columns: []*db.Column{{Name: "id", Kind: db.KindString}}}})
		if len(m.Statements) != 1 {
			t.Errorf("statements %q", m.Statements)
		}
	})

	t.Run("role", func(t *testing.T) {
		t.Parallel()
		role, admin := sqldbtest.Name(), newPool(t)
		fallback := role + "_fallback"
		t.Cleanup(func() {
			dropSchema(t, admin, role)
			dropSchema(t, admin, fallback)
			if _, err := admin.Exec(context.WithoutCancel(t.Context()), "DROP ROLE "+role); err != nil {
				t.Error(err)
			}
		})
		exec(t, admin, "CREATE ROLE "+role, "CREATE SCHEMA "+role+" AUTHORIZATION "+role, "CREATE SCHEMA "+fallback+" AUTHORIZATION "+role)
		config := admin.Config()
		config.ConnConfig.RuntimeParams["role"] = role
		config.ConnConfig.RuntimeParams["search_path"] = `"$user", ` + fallback
		pool, err := pgxpool.NewWithConfig(t.Context(), config)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		// Each table is taken from the first schema that has it.
		exec(t, pool, `CREATE TABLE account (id text PRIMARY KEY, "providerId" text NOT NULL)`,
			"CREATE TABLE "+fallback+".account (id text PRIMARY KEY, issuer text NOT NULL)",
			"CREATE TABLE "+fallback+".session (id text PRIMARY KEY, token text NOT NULL)")
		d, _ := plan(t, postgres.New(pool, postgres.Options{}), db.Schema{
			{Key: "account", Name: "account", Columns: []*db.Column{{Name: "id", Kind: db.KindString}, {Name: "providerId", Kind: db.KindString}}},
			{Key: "session", Name: "session", Columns: []*db.Column{{Name: "id", Kind: db.KindString}, {Name: "token", Kind: db.KindString}}},
		})
		if found := check(t, d); len(found) > 0 {
			t.Errorf("findings %v", found)
		}
	})
}

// TestDroppedSchema reads the catalog in a snapshot that still lists the tables
// of a schema that is already gone.
func TestDroppedSchema(t *testing.T) {
	t.Parallel()
	admin, dropped := newPool(t), sqldbtest.Name()
	exec(t, admin, "CREATE SCHEMA "+dropped, "CREATE TABLE "+dropped+".session (id serial)")
	one := stdlib.OpenDB(*admin.Config().ConnConfig)
	defer one.Close()
	one.SetMaxOpenConns(1)
	if _, err := one.ExecContext(t.Context(), "BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT 1"); err != nil {
		t.Fatal(err)
	}
	exec(t, admin, "DROP SCHEMA "+dropped+" CASCADE")
	d, m := plan(t, postgres.NewSQL(one, postgres.Options{}), db.Schema{{Key: "session", Name: "session", Columns: []*db.Column{{Name: "id", Kind: db.KindString}}}})
	if len(m.Statements) != 1 {
		t.Errorf("statements %q", m.Statements)
	}
	if found := check(t, d); len(found) != 1 || found[0].Problem != db.MissingTable {
		t.Errorf("findings %v", found)
	}
	if _, err := one.ExecContext(t.Context(), "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
}

func TestForeignTable(t *testing.T) {
	t.Parallel()
	pool, name := newPool(t), sqldbtest.Name()
	exec(t, pool, "CREATE FOREIGN DATA WRAPPER "+name)
	t.Cleanup(func() {
		if _, err := pool.Exec(context.WithoutCancel(t.Context()), "DROP FOREIGN DATA WRAPPER "+name+" CASCADE"); err != nil {
			t.Error(err)
		}
	})
	exec(t, pool, "CREATE SERVER "+name+" FOREIGN DATA WRAPPER "+name, "CREATE FOREIGN TABLE session (id text NOT NULL, token text NOT NULL) SERVER "+name)
	d, _ := plan(t, postgres.New(pool, postgres.Options{}), db.Schema{{Key: "session", Name: "session", Columns: []*db.Column{{Name: "id", Kind: db.KindString}, {Name: "token", Kind: db.KindString}}}})
	if found := check(t, d); len(found) > 0 {
		t.Errorf("findings %v", found)
	}
}

func TestWithSchema(t *testing.T) {
	t.Parallel()
	pool := newPool(t)
	name := sqldbtest.Name() + ".dotted" // still one identifier
	t.Cleanup(func() { dropSchema(t, pool, `"`+name+`"`) })
	// A table of the same name outside the schema does not count.
	exec(t, pool, `CREATE TABLE "user" (id text)`)
	schema := sqldbtest.Schema(db.RandomIDs, false)
	d, m := plan(t, postgres.New(pool, postgres.Options{Schema: name}), schema)
	if m.Statements[0] != `create schema if not exists "`+name+`"` || !strings.HasPrefix(m.Statements[1], `create table "`+name+`"."user" (`) {
		t.Errorf("statements start with %q", m.Statements[:2])
	}
	all := strings.Join(m.Statements, "\n")
	for _, want := range []string{`references "` + name + `"."user" ("id")`, `create index "session_userId_idx" on "` + name + `"."session"`} {
		if !strings.Contains(all, want) {
			t.Errorf("no statement contains %s", want)
		}
	}
	if strings.Contains(all, `create table "user"`) {
		t.Error("a statement is not qualified")
	}
	if err := m.Apply(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := tablesIn(t, pool, name); len(got) != len(schema) {
		t.Errorf("tables %q", got)
	}
	if found := check(t, d); len(found) > 0 {
		t.Errorf("findings %v", found)
	}
	if again, err := d.(db.Migrator).PlanMigration(t.Context()); err != nil || len(again.Statements) > 0 {
		t.Errorf("second plan %v, %v", again, err)
	}
}

// TestUUIDsInTextColumns covers an application that switched to UUIDs: its old
// tables hold other ids in text columns, and those rows must still be found.
func TestUUIDsInTextColumns(t *testing.T) {
	t.Parallel()
	pool := newPool(t)
	exec(t, pool, `CREATE TABLE "user" (id text PRIMARY KEY, authority text, attempts integer NOT NULL)`,
		`INSERT INTO "user" VALUES ('legacy-id', 'a', 1)`)
	table := userTable()
	d := sqldbtest.Open(t, postgres.New(pool, postgres.Options{}), db.Schema{table}, db.UUIDs)
	for id, want := range map[string]int64{"legacy-id": 1, "other-id": 0, "0190a0b0-0000-4000-8000-000000000000": 0} {
		if n, err := d.Count(t.Context(), table, []db.Cond{eq(table, "id", id)}); err != nil || n != want {
			t.Errorf("%s: %d, %v", id, n, err)
		}
	}
}

func TestOpen(t *testing.T) {
	t.Parallel()
	dsn := sqldbtest.DSN(t, "BETTERAUTH_TEST_POSTGRES")
	database, err := postgres.Open(dsn, postgres.Options{DisableTransactions: true})
	if err != nil {
		t.Fatal(err)
	}
	d, err := database.Open(t.Context(), db.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Begin(t.Context()); err != db.ErrNoTransactions {
		t.Errorf("Begin = %v", err)
	}
	if err := errors.Join(postgres.New(database.Pool(), postgres.Options{}).Close(), database.Pool().Ping(t.Context())); err != nil {
		t.Errorf("closing an adapter on the pool of someone else: %v", err)
	}
	if err := database.Close(); err != nil {
		t.Error(err)
	}
	if err := database.Pool().Ping(t.Context()); err == nil {
		t.Error("the pool is still open")
	}
	if _, err := postgres.Open("postgres://%", postgres.Options{}); err == nil {
		t.Error("an invalid connection string was accepted")
	}
	if _, err := postgres.New(nil, postgres.Options{}).Open(t.Context(), db.OpenOptions{}); err == nil {
		t.Error("a nil pool was accepted")
	}
	if _, err := postgres.New(database.Pool(), postgres.Options{Isolation: sql.LevelLinearizable}).Open(t.Context(), db.OpenOptions{}); err == nil {
		t.Error("an unsupported isolation level was accepted")
	}
}

// TestLongFoldedList has more values than a statement may have arguments. Only a list
// that ignores case has one for each.
func TestLongFoldedList(t *testing.T) {
	t.Parallel()
	table := userTable()
	d := sqldbtest.Open(t, postgres.New(newPool(t), postgres.Options{}), db.Schema{table}, db.RandomIDs)
	insertUser(t, d, table, "Wanted")
	list := slices.Repeat([]any{`a "filler"`}, 66_000)
	for want, last := range []string{"other", "WANTED"} {
		in := db.Cond{Column: table.Column("id"), Op: db.OpIn, Value: append(list, last), Fold: true}
		if n, err := d.Count(t.Context(), table, []db.Cond{in}); err != nil || n != int64(want) {
			t.Errorf("%s: %d, %v", last, n, err)
		}
	}
}

// TestJSONFilters keeps each value of a list on a JSON column.
func TestJSONFilters(t *testing.T) {
	t.Parallel()
	meta := &db.Column{Name: "meta", Kind: db.KindJSON}
	table := &db.Table{Key: "doc", Name: "doc", Columns: []*db.Column{{Name: "id", Kind: db.KindString}, meta}}
	d := sqldbtest.Open(t, postgres.New(newPool(t), postgres.Options{}), db.Schema{table}, db.RandomIDs)
	for id, v := range map[string]any{"1": 1, "2": 2, "s": "text", "a": []any{map[string]any{"type": "payment"}}} {
		if _, err := d.Insert(t.Context(), &db.Insert{Table: table, Values: []db.Assign{{Column: table.Columns[0], Value: id}, {Column: meta, Value: v}}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		cond db.Cond
		want int64
	}{
		{db.Cond{Column: meta, Op: db.OpIn, Value: []any{1, 2, 3}}, 2},
		{db.Cond{Column: meta, Op: db.OpNotIn, Value: []any{1, "text"}}, 2},
		{db.Cond{Column: meta, Op: db.OpEq, Value: []any{map[string]any{"type": "payment"}}}, 1},
	} {
		if n, err := d.Count(t.Context(), table, []db.Cond{tt.cond}); err != nil || n != tt.want {
			t.Errorf("%v: %d, %v, want %d", tt.cond.Value, n, err, tt.want)
		}
	}
}
