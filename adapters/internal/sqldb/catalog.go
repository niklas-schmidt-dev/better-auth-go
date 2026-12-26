package sqldb

import (
	"context"
	"strconv"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Read runs a query on the system catalog and calls scan for every row. The
// columns of the result have the given kinds and may be null.
func Read(ctx context.Context, c Conn, query string, args []any, kinds []db.Kind, scan func(func(...any) error) error) error {
	cols := make([]*db.Column, len(kinds))
	for i, k := range kinds {
		cols[i] = &db.Column{Name: "#" + strconv.Itoa(i+1), Kind: k, Nullable: true}
	}
	rows, err := c.Query(ctx, query, args, cols)
	if err != nil {
		return err
	}
	res, err := buffer(rows, cols)
	if err != nil {
		return err
	}
	for res.Next() {
		if err := scan(res.Scan); err != nil {
			return err
		}
	}
	return nil
}

// ReadString returns the string in the first row, or "" for NULL.
func ReadString(ctx context.Context, c Conn, query string, args ...any) (string, error) {
	var out *string
	err := Read(ctx, c, query, args, []db.Kind{db.KindString}, func(scan func(...any) error) error { return scan(&out) })
	if err != nil || out == nil {
		return "", err
	}
	return *out, nil
}

var tableKinds = []db.Kind{db.KindString, db.KindBool, db.KindString, db.KindString, db.KindBool, db.KindBool, db.KindInt}

// ReadTables reads the columns of all tables in one schema. The query returns
// the table name, whether it is virtual, and the name, type, nullability,
// default and maximal size of a column, grouped by table.
func ReadTables(ctx context.Context, c Conn, schema, query string, args ...any) ([]TableInfo, error) {
	var out []TableInfo
	err := Read(ctx, c, query, args, tableKinds, func(scan func(...any) error) error {
		var (
			table   string
			virtual bool
			col     ColumnInfo
			size    *int64
		)
		if err := scan(&table, &virtual, &col.Name, &col.Type, &col.Nullable, &col.HasDefault, &size); err != nil {
			return err
		}
		if size != nil {
			col.Bytes = max(0, *size)
		}
		if n := len(out); n == 0 || out[n-1].Name != table {
			out = append(out, TableInfo{Schema: schema, Name: table, Virtual: virtual})
		}
		t := &out[len(out)-1]
		t.Columns = append(t.Columns, col)
		return nil
	})
	return out, err
}

var indexKinds = []db.Kind{db.KindString, db.KindString, db.KindString, db.KindBool, db.KindBool}

// ReadIndexes reads the indexes of one schema. The query returns the table, the
// index, a column or NULL for an expression, whether the index is unique and
// whether it covers all rows and complete values. The rows are ordered by
// table, index and position.
func ReadIndexes(ctx context.Context, c Conn, schema, query string, args ...any) ([]IndexInfo, error) {
	var out []IndexInfo
	err := Read(ctx, c, query, args, indexKinds, func(scan func(...any) error) error {
		var (
			table, name  string
			column       *string
			unique, full bool
		)
		if err := scan(&table, &name, &column, &unique, &full); err != nil {
			return err
		}
		if n := len(out); n == 0 || out[n-1].Table != table || out[n-1].Name != name {
			out = append(out, IndexInfo{Schema: schema, Table: table, Name: name, Unique: unique, Full: true})
		}
		i := &out[len(out)-1]
		i.Full = i.Full && full && column != nil
		if column != nil {
			i.Columns = append(i.Columns, *column)
		}
		return nil
	})
	return out, err
}

// EachSchema collects the results of read for several schemas.
func EachSchema[T any](schemas []string, read func(schema string) ([]T, error)) ([]T, error) {
	var out []T
	for _, s := range schemas {
		found, err := read(s)
		if err != nil {
			return nil, err
		}
		out = append(out, found...)
	}
	return out, nil
}
