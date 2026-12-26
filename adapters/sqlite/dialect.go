package sqlite

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/internal/sqldb"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

type dialect struct{}

func (dialect) Name() string { return "sqlite" }

func (dialect) Syntax() sqldb.Syntax {
	return sqldb.Syntax{
		Quote:            '"',
		Param:            func(b []byte, _ int) []byte { return append(b, '?') },
		Returning:        sqldb.ReturningClause,
		NoLimit:          " LIMIT -1",
		MaxArgs:          32766,
		JSONRows:         func(param string, _ []any) string { return "json_each(" + param + ")" },
		EmptyInsert:      " DEFAULT VALUES",
		AddColumn:        " add column ",
		SharedIndexNames: true,
		// An expression has no declared type. For a column declared as a date the
		// drivers would guess the format, each in its own way, which takes longer
		// than the query.
		TimeOperator: "+",
	}
}

func (dialect) Bind(v any) any { return sqldb.BindISO(v) }

// Result codes, https://www.sqlite.org/rescode.html.
const (
	codeBusy       = 5
	codeLocked     = 6
	codeNoMemory   = 7
	codeInterrupt  = 9
	codeIO         = 10
	codeFull       = 13
	codePrimaryKey = 1555
	codeUnique     = 2067
	codeRowID      = 2579
)

// Classify works with any driver: modernc.org/sqlite has a Code method,
// mattn/go-sqlite3 has fields, and the text of SQLite itself never contains
// values.
func (dialect) Classify(err error) sqldb.Class {
	code := resultCode(err)
	switch {
	case code == codePrimaryKey || code == codeUnique || code == codeRowID:
		return sqldb.Unique
	case code&0xff == codeBusy || code&0xff == codeLocked:
		return sqldb.Busy
	}
	switch code & 0xff {
	case codeNoMemory, codeInterrupt, codeIO, codeFull: // https://www.sqlite.org/lang_transaction.html
		return sqldb.Fatal
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "UNIQUE constraint failed"):
		return sqldb.Unique
	case strings.Contains(msg, "database is locked"), strings.Contains(msg, "database table is locked"):
		return sqldb.Busy
	case strings.Contains(msg, "no such table"): // which has no code of its own
		return sqldb.NoTable
	}
	return sqldb.Permanent
}

func resultCode(err error) int {
	if e, ok := errors.AsType[interface {
		error
		Code() int
	}](err); ok {
		return e.Code()
	}
	for ; err != nil; err = errors.Unwrap(err) {
		v := reflect.ValueOf(err)
		if v.Kind() == reflect.Pointer {
			v = v.Elem()
		}
		if v.Kind() != reflect.Struct {
			continue
		}
		if f := v.FieldByName("ExtendedCode"); f.IsValid() && f.CanInt() && f.Int() != 0 {
			return int(f.Int())
		}
	}
	return 0
}

func (dialect) ColumnType(c sqldb.ColumnSpec) string {
	if c.IsID() {
		if c.IDs.Serial() {
			return "integer"
		}
		return "text"
	}
	switch c.Kind {
	case db.KindInt:
		if c.BigInt {
			return "bigint"
		}
		return "integer"
	case db.KindFloat:
		return "real"
	case db.KindBool:
		return "integer"
	case db.KindTime:
		return "date"
	}
	return "text"
}

func (dialect) PrimaryKey(ids db.IDs) string {
	if ids.Serial() {
		// Without autoincrement SQLite hands out the id of a deleted last row
		// again.
		return "integer not null primary key autoincrement"
	}
	return "text not null primary key"
}

func (dialect) Accepts(k db.Kind, reported string) bool {
	var types []string
	switch k {
	case db.KindInt, db.KindFloat:
		types = []string{"integer", "real", "bigint"}
	case db.KindBool:
		types = []string{"integer", "boolean"}
	case db.KindTime:
		types = []string{"date", "integer"}
	default:
		types = []string{"text"}
	}
	return slices.Contains(types, reported)
}

func (dialect) DefaultSchema(context.Context, sqldb.Conn) (string, error) { return "main", nil }

func (dialect) SearchPath(context.Context, sqldb.Conn) ([]string, error) {
	return []string{"main"}, nil
}

func quoted(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }

func (dialect) Tables(ctx context.Context, c sqldb.Conn, schemas []string) ([]sqldb.TableInfo, error) {
	return sqldb.EachSchema(schemas, func(s string) ([]sqldb.TableInfo, error) {
		// An INTEGER PRIMARY KEY is generated unless it has an index of its
		// own, which means that it is no alias of the rowid.
		return sqldb.ReadTables(ctx, c, s, `
SELECT m.name, m.type = 'view', t.name, t.type, t."notnull" = 0,
	t.dflt_value IS NOT NULL OR (t.pk = 1 AND LOWER(t.type) = 'integer' AND NOT EXISTS (
		SELECT 1 FROM pragma_index_list(m.name, ?) AS l WHERE l.origin = 'pk')),
	NULL
FROM `+quoted(s)+`.sqlite_master AS m
INNER JOIN pragma_table_info(m.name, ?) AS t
WHERE m.type IN ('table', 'view') AND m.name NOT LIKE 'sqlite!_%' ESCAPE '!'
ORDER BY m.name, t.cid`, s, s)
	})
}

func (dialect) Indexes(ctx context.Context, c sqldb.Conn, schemas []string) ([]sqldb.IndexInfo, error) {
	return sqldb.EachSchema(schemas, func(s string) ([]sqldb.IndexInfo, error) {
		return sqldb.ReadIndexes(ctx, c, s, `
SELECT m.name, l.name, i.name, l."unique", l.partial = 0
FROM `+quoted(s)+`.sqlite_master AS m
INNER JOIN pragma_index_list(m.name, ?) AS l
INNER JOIN pragma_index_info(l.name, ?) AS i
WHERE m.type = 'table'
ORDER BY m.name, l.name, i.seqno`, s, s)
	})
}

// Lock has nothing to do: transactions start with BEGIN IMMEDIATE.
func (dialect) Lock(context.Context, sqldb.Conn) (func(context.Context) error, error) {
	return func(context.Context) error { return nil }, nil
}
