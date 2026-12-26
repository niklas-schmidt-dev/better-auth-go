// Package sqldbtest holds the tests that all SQL adapters share, next to the
// conformance suite in db/dbtest.
package sqldbtest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"os"
	"strings"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// DSN returns the test database named by an environment variable, or skips.
func DSN(tb testing.TB, name string) string {
	tb.Helper()
	dsn := os.Getenv(name)
	if dsn == "" {
		tb.Skip(name + " is not set, see scripts/testdb.sh")
	}
	return dsn
}

// Name returns a random name for a schema or database.
func Name() string { return "ba_" + strings.ToLower(rand.Text()) }

// Exec runs statements on a *sql.DB.
func Exec(pool *sql.DB) func(ctx context.Context, query string) error {
	return func(ctx context.Context, query string) error {
		_, err := pool.ExecContext(ctx, query)
		return err
	}
}

// Open opens an adapter and creates the tables of the schema.
func Open(tb testing.TB, o db.Opener, schema db.Schema, ids db.IDs) db.Driver {
	tb.Helper()
	d, err := o.Open(tb.Context(), db.OpenOptions{Schema: schema, IDs: ids})
	if err != nil {
		tb.Fatal(err)
	}
	Migrate(tb, d)
	return d
}

// Migrate applies the pending migration of a driver and returns its statements.
func Migrate(tb testing.TB, d db.Driver) []string {
	tb.Helper()
	m, err := d.(db.Migrator).PlanMigration(tb.Context())
	if err != nil {
		tb.Fatal(err)
	}
	if err := m.Apply(tb.Context()); err != nil {
		tb.Fatal(err)
	}
	return m.Statements
}
