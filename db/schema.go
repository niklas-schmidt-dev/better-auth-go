// Package db is the typed storage layer of better-auth-go.
//
// Models are plain structs with `db` tags. A [Conn] stores and loads them
// through a [Driver], which adapters/postgres and its siblings provide:
//
//	s, err := conn.First[Session](ctx, db.Eq("token", token))
//	if errors.Is(err, db.ErrNotFound) { ... }
//
// Table and column names, additional columns and plugin columns are runtime
// configuration, so a Conn works on a resolved [Schema] rather than on the
// struct alone. Columns without a struct field land in the model's [Values].
package db

import "slices"

// Kind is the logical type of a column.
type Kind uint8

const (
	KindString Kind = iota + 1
	KindInt         // int64; 32-bit column unless Column.BigInt
	KindFloat
	KindBool
	KindTime // stored with millisecond precision, always UTC
	KindJSON
	KindStrings // string[]
	KindInts    // number[]
)

// Reference declares a foreign key. Table is a schema key ("user"), never a
// custom table name.
type Reference struct {
	Table    string
	Column   string
	OnDelete OnDelete
}

// OnDelete is a referential action. The zero value cascades.
type OnDelete uint8

const (
	Cascade OnDelete = iota
	NoAction
	Restrict
	SetNull
	SetDefault
)

// Column describes one column. Name is the logical, JSON-facing name that
// queries use; DBName is the physical one.
type Column struct {
	Name     string
	DBName   string // defaults to Name
	Kind     Kind
	Nullable bool
	Unique   bool
	Index    bool
	BigInt   bool
	// Sortable picks an indexable text type on dialects that need one.
	Sortable bool
	// Enum restricts a KindString column.
	Enum []string
	Ref  *Reference

	// Hidden columns never leave the server through an API response.
	Hidden bool
	// ReadOnly columns are rejected in user-supplied input.
	ReadOnly bool
	// Optional marks input that may be omitted even though the column is not
	// nullable. Columns with a Default are always optional.
	Optional bool

	// Default supplies the value of an insert that does not set the column.
	Default func() any
	// DefaultConst marks a Default that always returns the same value. A
	// migration that adds the column fills existing rows with it.
	DefaultConst bool
	// OnUpdate supplies the value of an update that does not set the column.
	OnUpdate func() any
	// Encode and Decode run between the application and the stored value.
	Encode func(any) (any, error)
	Decode func(any) (any, error)
	// Validate checks and may replace user-supplied input.
	Validate func(any) (any, error)
}

// Physical returns the column's name in the database.
func (c *Column) Physical() string {
	if c.DBName != "" {
		return c.DBName
	}
	return c.Name
}

// IsID reports whether the column holds an id: its table's own or, through a
// reference, that of another one.
func (c *Column) IsID() bool {
	return c.Name == "id" || c.Ref != nil && c.Ref.Column == "id"
}

// Index is a table-level index over logical column names.
type Index struct {
	Name    string // derived from table and columns when empty; set in a resolved Schema
	Columns []string
	Unique  bool
	// Advisory marks an index that only makes queries faster. A database that
	// cannot index the columns as they are declared goes without it, as MySQL
	// and SQL Server do for text of any length, and so does one that has an
	// index for the same columns already.
	Advisory bool
}

// Table describes one model. Key is the stable schema key ("user"); Name the
// physical table name.
type Table struct {
	Key     string
	Name    string
	Columns []*Column
	Indexes []Index
	// Unmanaged tables are left out of migrations.
	Unmanaged bool
	// Order sorts table creation; 0 sorts last.
	Order int
}

// Column returns the column with the logical name, or nil.
func (t *Table) Column(name string) *Column {
	i := slices.IndexFunc(t.Columns, func(c *Column) bool { return c.Name == name })
	if i < 0 {
		return nil
	}
	return t.Columns[i]
}

// Set adds columns, replacing those with the same logical name in place.
func (t *Table) Set(columns ...*Column) {
	for _, c := range columns {
		if i := slices.IndexFunc(t.Columns, func(o *Column) bool { return o.Name == c.Name }); i >= 0 {
			t.Columns[i] = c
			continue
		}
		t.Columns = append(t.Columns, c)
	}
}

// Schema is the resolved set of tables, in creation order.
type Schema []*Table

// Table returns the table with the schema key, or nil.
func (s Schema) Table(key string) *Table {
	i := slices.IndexFunc(s, func(t *Table) bool { return t.Key == key })
	if i < 0 {
		return nil
	}
	return s[i]
}
