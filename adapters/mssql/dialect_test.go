package mssql

import (
	"errors"
	"fmt"
	"testing"

	mssql "github.com/microsoft/go-mssqldb"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/internal/sqldb"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/internal/sqldbtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

func TestClassify(t *testing.T) {
	t.Parallel()
	for number, want := range map[int32]sqldb.Class{
		2601: sqldb.Unique, 2627: sqldb.Unique, 1205: sqldb.Conflict, 3960: sqldb.Conflict, 1222: sqldb.Busy, 208: sqldb.NoTable,
		547: sqldb.Permanent, 2628: sqldb.Permanent,
	} {
		if got := (dialect{}).Classify(fmt.Errorf("insert: %w", mssql.Error{Number: number})); got != want {
			t.Errorf("%d: %d, want %d", number, got, want)
		}
	}
	if got := (dialect{}).Classify(errors.New("duplicate key")); got != sqldb.Permanent {
		t.Errorf("text only: %d", got)
	}
}

func TestAccepts(t *testing.T) {
	t.Parallel()
	sqldbtest.TestAccepts(t, dialect{}.Accepts, map[db.Kind][]string{
		db.KindString:  {"varchar"},
		db.KindInt:     {"int", "bigint"},
		db.KindFloat:   {"float"},
		db.KindBool:    {"smallint"},
		db.KindTime:    {"datetime2"},
		db.KindJSON:    {"varchar", "json"},
		db.KindStrings: {"varchar", "json"},
	}, map[db.Kind][]string{
		db.KindInt:  {"varchar"},
		db.KindBool: {"int"},
	})
}
