package betterauthtest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "modernc.org/sqlite" // driver "sqlite"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/postgres"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/sqlite"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// opener connects only if the configuration keeps the default database.
type opener func(ctx context.Context, opts db.OpenOptions) (db.Driver, error)

func (f opener) Open(ctx context.Context, opts db.OpenOptions) (db.Driver, error) {
	return f(ctx, opts)
}

// openTestDatabase returns an empty database that is dropped after the test.
func openTestDatabase(tb testing.TB, name string) db.Opener {
	tb.Helper()
	switch name {
	case "", "sqlite":
		return opener(func(ctx context.Context, opts db.OpenOptions) (db.Driver, error) {
			pool, err := sql.Open("sqlite", ":memory:")
			if err != nil {
				return nil, err
			}
			tb.Cleanup(func() { _ = pool.Close() })
			return sqlite.New(pool).Open(ctx, opts)
		})
	case "memory":
		return memory.New()
	case "postgres":
		dsn := os.Getenv("BETTERAUTH_TEST_POSTGRES")
		if dsn == "" {
			tb.Skip("BETTERAUTH_TEST_POSTGRES is not set")
		}
		return opener(func(ctx context.Context, opts db.OpenOptions) (db.Driver, error) {
			pool, err := newPostgres(ctx, tb, dsn)
			if err != nil {
				return nil, err
			}
			return postgres.New(pool).Open(ctx, opts)
		})
	}
	tb.Fatalf("unknown test database %q", name)
	return nil
}

// newPostgres returns a pool whose search_path is a new, empty schema.
func newPostgres(ctx context.Context, tb testing.TB, dsn string) (*pgxpool.Pool, error) {
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	schema := "ba_test_" + strings.ToLower(rand.Text())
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
	return pool, err
}
