package sqlite

import (
	"errors"
	"fmt"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/internal/sqldb"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/internal/sqldbtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// mattnError has the shape of the error of mattn/go-sqlite3, whose codes are
// fields of integer types.
type mattnError struct {
	Code         mattnCode
	ExtendedCode mattnCode
	msg          string
}

type mattnCode int

func (e mattnError) Error() string { return e.msg }

type codeError int

func (e codeError) Error() string { return "constraint failed" }
func (e codeError) Code() int     { return int(e) }

func TestClassify(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		err  error
		want sqldb.Class
	}{
		{"unique code", codeError(2067), sqldb.Unique},
		{"primary key code", codeError(1555), sqldb.Unique},
		{"rowid code", codeError(2579), sqldb.Unique},
		{"foreign key code", codeError(787), sqldb.Permanent},
		{"not null code", codeError(1299), sqldb.Permanent},
		{"busy code", codeError(5), sqldb.Busy},
		{"busy snapshot code", codeError(517), sqldb.Busy},
		{"locked code", codeError(6), sqldb.Busy},
		{"wrapped", fmt.Errorf("insert: %w", codeError(2067)), sqldb.Unique},
		{"mattn unique", mattnError{19, 2067, "UNIQUE constraint failed: user.email"}, sqldb.Unique},
		{"mattn pointer", &mattnError{19, 1555, "constraint failed"}, sqldb.Unique},
		{"mattn busy", mattnError{5, 0, "database is locked"}, sqldb.Busy},
		{"mattn check", mattnError{19, 275, "CHECK constraint failed: x"}, sqldb.Permanent},
		{"message only", errors.New("sqlite: UNIQUE constraint failed: user.email"), sqldb.Unique},
		{"missing table", errors.New("SQL logic error: no such table: user (1)"), sqldb.NoTable},
		{"other", errors.New("near \"x\": syntax error"), sqldb.Permanent},
	} {
		if got := (dialect{}).Classify(tt.err); got != tt.want {
			t.Errorf("%s: %d, want %d", tt.name, got, tt.want)
		}
	}
}

func TestAccepts(t *testing.T) {
	t.Parallel()
	sqldbtest.TestAccepts(t, dialect{}.Accepts, map[db.Kind][]string{
		db.KindString:  {"TEXT"},
		db.KindInt:     {"INTEGER", "bigint"},
		db.KindFloat:   {"REAL"},
		db.KindBool:    {"INTEGER"},
		db.KindTime:    {"date"},
		db.KindJSON:    {"TEXT"},
		db.KindStrings: {"TEXT"},
	}, map[db.Kind][]string{
		db.KindInt:     {"TEXT"},
		db.KindStrings: {"JSON"},
	})
}
