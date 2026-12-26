package mysql

import (
	"errors"
	"fmt"
	"testing"

	"github.com/go-sql-driver/mysql"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/internal/sqldb"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/internal/sqldbtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

func TestClassify(t *testing.T) {
	t.Parallel()
	for number, want := range map[uint16]sqldb.Class{
		1062: sqldb.Unique, 1586: sqldb.Unique, 1213: sqldb.Conflict, 1205: sqldb.Busy, 1146: sqldb.NoTable,
		1406: sqldb.Permanent, 1555: sqldb.Permanent, 1452: sqldb.Permanent,
	} {
		err := fmt.Errorf("insert: %w", &mysql.MySQLError{Number: number, Message: "Duplicate entry"})
		if got := (dialect{}).Classify(err); got != want {
			t.Errorf("%d: %d, want %d", number, got, want)
		}
	}
	if got := (dialect{}).Classify(errors.New("Duplicate entry")); got != sqldb.Permanent {
		t.Errorf("text only: %d", got)
	}
}

func TestAccepts(t *testing.T) {
	t.Parallel()
	sqldbtest.TestAccepts(t, dialect{}.Accepts, map[db.Kind][]string{
		db.KindString:  {"text", "varchar(255)"},
		db.KindInt:     {"int", "bigint"},
		db.KindFloat:   {"double"},
		db.KindBool:    {"tinyint"},
		db.KindTime:    {"timestamp"},
		db.KindJSON:    {"json"},
		db.KindStrings: {"json"},
	}, map[db.Kind][]string{
		db.KindInt:  {"varchar"},
		db.KindJSON: {"text"},
	})
}
