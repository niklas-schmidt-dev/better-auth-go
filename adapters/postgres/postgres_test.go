package postgres_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/internal/sqldbtest"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/postgres"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/db/dbtest"
)

// newPool returns a pool whose search_path is a new, empty schema.
func newPool(tb testing.TB) *pgxpool.Pool {
	tb.Helper()
	return newPoolMode(tb, pgx.QueryExecModeCacheStatement)
}

func newPoolMode(tb testing.TB, mode pgx.QueryExecMode) *pgxpool.Pool {
	tb.Helper()
	dsn := sqldbtest.DSN(tb, "BETTERAUTH_TEST_POSTGRES")
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		tb.Fatal(err)
	}
	name := sqldbtest.Name()
	config.ConnConfig.RuntimeParams["search_path"] = name
	config.ConnConfig.DefaultQueryExecMode = mode
	config.MaxConns = 8
	pool, err := pgxpool.NewWithConfig(tb.Context(), config)
	if err != nil {
		tb.Fatal(err)
	}
	if _, err := pool.Exec(tb.Context(), "CREATE SCHEMA "+name); err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() {
		dropSchema(tb, pool, name)
		pool.Close()
	})
	return pool
}

func dropSchema(tb testing.TB, pool *pgxpool.Pool, name string) {
	if _, err := pool.Exec(context.WithoutCancel(tb.Context()), "DROP SCHEMA IF EXISTS "+name+" CASCADE"); err != nil {
		tb.Error(err)
	}
}

func newSQL(tb testing.TB) *sql.DB {
	tb.Helper()
	return stdlib.OpenDBFromPool(newPool(tb))
}

func TestConformance(t *testing.T) {
	t.Parallel()
	mode := func(m pgx.QueryExecMode) func(*testing.T, db.Schema) db.Opener {
		return func(t *testing.T, _ db.Schema) db.Opener { return postgres.New(newPoolMode(t, m), postgres.Options{}) }
	}
	for name, opener := range map[string]func(t *testing.T, schema db.Schema) db.Opener{
		"pgx": mode(pgx.QueryExecModeCacheStatement),
		// Connection poolers may require one of these.
		"pgx describe": mode(pgx.QueryExecModeCacheDescribe),
		"pgx exec":     mode(pgx.QueryExecModeExec),
		"pgx simple":   mode(pgx.QueryExecModeSimpleProtocol),
		"sql":          func(t *testing.T, _ db.Schema) db.Opener { return postgres.NewSQL(newSQL(t), postgres.Options{}) },
		"WithSchema": func(t *testing.T, _ db.Schema) db.Opener {
			pool, name := newPool(t), sqldbtest.Name()
			t.Cleanup(func() { dropSchema(t, pool, name) })
			return postgres.New(pool, postgres.Options{Schema: name})
		},
		"schema in table names": func(t *testing.T, schema db.Schema) db.Opener {
			pool, name := newPool(t), sqldbtest.Name()
			t.Cleanup(func() { dropSchema(t, pool, name) })
			if _, err := pool.Exec(t.Context(), "CREATE SCHEMA "+name); err != nil {
				t.Fatal(err)
			}
			for _, table := range schema {
				table.Name = name + "." + table.Name
			}
			return postgres.New(pool, postgres.Options{})
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			open := func(t *testing.T, schema db.Schema, ids db.IDs) db.Driver {
				return sqldbtest.Open(t, opener(t, schema), schema, ids)
			}
			t.Run("Driver", func(t *testing.T) { dbtest.TestDriver(t, open) })
			t.Run("Conn", func(t *testing.T) { dbtest.TestConn(t, open) })
		})
	}
}

func TestQueries(t *testing.T) {
	t.Parallel()
	sqldbtest.TestQueries(t, postgres.New(newPool(t), postgres.Options{}))
}

func TestPool(t *testing.T) { // not parallel: it counts goroutines
	config := newPool(t).Config()
	config.MinConns = 0
	for name, open := range map[string]func(pool *pgxpool.Pool) sqldbtest.Pool{
		"pgx": func(pool *pgxpool.Pool) sqldbtest.Pool {
			return sqldbtest.Pool{Opener: postgres.New(pool, postgres.Options{}), InUse: func() int { return int(pool.Stat().AcquiredConns()) }, Close: pool.Close}
		},
		"sql": func(pool *pgxpool.Pool) sqldbtest.Pool {
			database := stdlib.OpenDBFromPool(pool)
			p := sqldbtest.SQLPool(database, postgres.NewSQL(database, postgres.Options{}))
			p.Close = func() { database.Close(); pool.Close() }
			return p
		},
	} {
		t.Run(name, func(t *testing.T) {
			sqldbtest.TestPool(t, func(t *testing.T, conns int) sqldbtest.Pool {
				config := config.Copy()
				config.MaxConns = int32(conns)
				pool, err := pgxpool.NewWithConfig(t.Context(), config)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Exec(t.Context(), "DROP TABLE IF EXISTS badge, login, app_people"); err != nil {
					t.Fatal(err)
				}
				return open(pool)
			})
		})
	}
}

func TestSchemaChange(t *testing.T) {
	t.Parallel()
	for name, open := range map[string]func(pool *pgxpool.Pool) db.Opener{
		"pgx": func(pool *pgxpool.Pool) db.Opener { return postgres.New(pool, postgres.Options{}) },
		"sql": func(pool *pgxpool.Pool) db.Opener {
			return postgres.NewSQL(stdlib.OpenDBFromPool(pool), postgres.Options{})
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pool := newPool(t)
			exec := func(ctx context.Context, query string) error {
				_, err := pool.Exec(ctx, query)
				return err
			}
			sqldbtest.TestSchemaChange(t, sqldbtest.Database{Opener: open(pool), Exec: exec},
				[]string{"ALTER TABLE thing ADD COLUMN extra text"},
				[]string{"ALTER TABLE thing ALTER COLUMN amount TYPE bigint, ALTER COLUMN label TYPE varchar(200)"},
				[]string{"DROP TABLE thing", "CREATE TABLE thing (extra text, amount integer, label text, id text primary key)"},
			)
		})
	}
}

func TestMigrations(t *testing.T) {
	t.Parallel()
	sqldbtest.TestMigrations(t, "postgres", func(t *testing.T) sqldbtest.Database {
		pool := newPool(t)
		return sqldbtest.Database{Opener: postgres.New(pool, postgres.Options{}), Exec: func(ctx context.Context, query string) error {
			_, err := pool.Exec(ctx, query)
			return err
		}}
	})
}

func Benchmark(b *testing.B) {
	b.Run("pgx", func(b *testing.B) { sqldbtest.Benchmark(b, postgres.New(newPool(b), postgres.Options{})) })
	b.Run("sql", func(b *testing.B) { sqldbtest.Benchmark(b, postgres.NewSQL(newSQL(b), postgres.Options{})) })
}
