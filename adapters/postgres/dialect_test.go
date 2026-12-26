package postgres

import (
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/internal/sqldb"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/internal/sqldbtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

type stateError string

func (e stateError) Error() string    { return "failed" }
func (e stateError) SQLState() string { return string(e) }

func TestClassify(t *testing.T) {
	t.Parallel()
	for err, want := range map[error]sqldb.Class{
		&pgconn.PgError{Code: "23505"}:                           sqldb.Unique,
		&pgconn.PgError{Code: "23503"}:                           sqldb.Permanent,
		&pgconn.PgError{Code: "40001"}:                           sqldb.Conflict,
		&pgconn.PgError{Code: "40P01"}:                           sqldb.Conflict,
		&pgconn.PgError{Code: "55P03"}:                           sqldb.Busy,
		&pgconn.PgError{Code: "42P01"}:                           sqldb.NoTable,
		fmt.Errorf("insert: %w", &pgconn.PgError{Code: "23505"}): sqldb.Unique,
		stateError("23505"):                                      sqldb.Unique, // lib/pq
		errors.New("unique constraint"):                          sqldb.Permanent,
	} {
		if got := (dialect{}).Classify(err); got != want {
			t.Errorf("%v: %d, want %d", err, got, want)
		}
	}
}

func TestAccepts(t *testing.T) {
	t.Parallel()
	sqldbtest.TestAccepts(t, dialect{}.Accepts, map[db.Kind][]string{
		db.KindString:  {"text", "uuid", "varchar"},
		db.KindInt:     {"int4", "int8", "bigint"},
		db.KindFloat:   {"float8"},
		db.KindBool:    {"bool"},
		db.KindTime:    {"timestamptz"},
		db.KindJSON:    {"jsonb"},
		db.KindStrings: {"jsonb"},
	}, map[db.Kind][]string{
		db.KindInt:     {"text"},
		db.KindBool:    {"int4"},
		db.KindStrings: {"_text"},
	})
}
