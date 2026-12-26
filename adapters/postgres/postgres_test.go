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
		return func(t *testing.T, _ db.Schema) db.Opener { return postgres.New(newPoolMode(t, m)) }
	}
	for name, opener := range map[string]func(t *testing.T, schema db.Schema) db.Opener{
		"pgx": mode(pgx.QueryExecModeCacheStatement),
		// Connection poolers may require one of these.
		"pgx describe": mode(pgx.QueryExecModeCacheDescribe),
		"pgx exec":     mode(pgx.QueryExecModeExec),
		"pgx simple":   mode(pgx.QueryExecModeSimpleProtocol),
		"sql":          func(t *testing.T, _ db.Schema) db.Opener { return postgres.NewSQL(newSQL(t)) },
		"WithSchema": func(t *testing.T, _ db.Schema) db.Opener {
			pool, name := newPool(t), sqldbtest.Name()
			t.Cleanup(func() { dropSchema(t, pool, name) })
			return postgres.New(pool, postgres.WithSchema(name))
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
			return postgres.New(pool)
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
	sqldbtest.TestQueries(t, postgres.New(newPool(t)))
}

func TestMigrations(t *testing.T) {
	t.Parallel()
	sqldbtest.TestMigrations(t, "postgres", func(t *testing.T) sqldbtest.Database {
		pool := newPool(t)
		return sqldbtest.Database{Opener: postgres.New(pool), Exec: func(ctx context.Context, query string) error {
			_, err := pool.Exec(ctx, query)
			return err
		}}
	})
}

func Benchmark(b *testing.B) {
	b.Run("pgx", func(b *testing.B) { sqldbtest.Benchmark(b, postgres.New(newPool(b))) })
	b.Run("sql", func(b *testing.B) { sqldbtest.Benchmark(b, postgres.NewSQL(newSQL(b))) })
}
