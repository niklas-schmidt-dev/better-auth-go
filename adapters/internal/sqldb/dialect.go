// Package sqldb implements db.Driver for SQL databases. An adapter supplies a
// [Dialect] and a [Pool]; statements, row scanning, retries, migrations and the
// schema check are shared.
package sqldb

import (
	"context"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Dialect is what differs between the SQL databases.
type Dialect interface {
	// Name is the value of db.Driver.Name.
	Name() string
	Syntax() Syntax
	// Bind converts a bool or a time to the form the database stores. The
	// other kinds are converted by the caller.
	Bind(v any) any
	// Classify tells how a driver error is handled.
	Classify(err error) Class
	DDL
}

// DDL is the part of a Dialect that migrations and the schema check use.
type DDL interface {
	// ColumnType returns the declared type of a column other than the primary
	// key.
	ColumnType(ColumnSpec) string
	// PrimaryKey returns the definition of the id column after its name.
	PrimaryKey(db.IDs) string
	// Accepts reports whether a column of the reported type can hold a kind.
	Accepts(k db.Kind, reported string) bool
	// DefaultSchema names the schema unqualified tables are created in. It is
	// empty where that needs no name.
	DefaultSchema(ctx context.Context, c Conn) (string, error)
	// SearchPath lists the schemas in which an unqualified table is found.
	SearchPath(ctx context.Context, c Conn) ([]string, error)
	// Tables and Indexes describe the schemas. An empty name stands for the
	// current database.
	Tables(ctx context.Context, c Conn, schemas []string) ([]TableInfo, error)
	Indexes(ctx context.Context, c Conn, schemas []string) ([]IndexInfo, error)
	// Lock keeps other migrations of this database away until the
	// transaction c belongs to ends or unlock is called.
	Lock(ctx context.Context, c Conn) (unlock func(context.Context) error, err error)
}

// Syntax holds the differences in the generated statements.
type Syntax struct {
	// Quote delimits identifiers.
	Quote byte
	// Param appends the placeholder of argument n, counted from 1.
	Param func(b []byte, n int) []byte
	// Returning selects how written rows are read back.
	Returning Returning
	// Top is set for TOP (n) and OFFSET ... FETCH instead of LIMIT.
	Top bool
	// NoLimit is the LIMIT that goes with a lone OFFSET, if one is required.
	NoLimit string
	// ArrayIn passes the list of an IN predicate as one array argument.
	ArrayIn bool
	// MaxArgs limits the number of arguments of a statement. A list of an IN
	// predicate that comes near it is passed as one JSON array: JSONRows returns
	// the table that has its elements in the column "value", given the placeholder
	// and the elements, which are all strings, int64 or float64. The comparison has
	// to use the collation of the column. Without JSONRows such lists are errors of
	// the database.
	MaxArgs  int
	JSONRows func(param string, list []any) string
	// ILike marks support for ILIKE. Other databases compare LOWER values.
	ILike bool
	// LikeClass is set where [ starts a character class in LIKE.
	LikeClass bool
	// ForUpdate is appended to the subquery that picks the row of a
	// single-row write.
	ForUpdate string
	// CastASCII compares text columns with a varchar argument, since the
	// nvarchar the driver sends would keep SQL Server from seeking the index.
	CastASCII bool
	// LockingReads is set where a plain SELECT takes locks, so that it can be
	// the victim of a deadlock at any row.
	LockingReads bool
	// EmptyInsert is what follows the table name of an insert without values.
	EmptyInsert string
	// IdentityInsert is set if storing an explicit serial id must be allowed
	// per statement.
	IdentityInsert bool
	// AddColumn is the keyword between the table and a new column.
	AddColumn string
	// NullsCollide is set where a unique index accepts one NULL only.
	NullsCollide bool
	// TimeOperator is applied to the time columns that are read. It must not change
	// the value.
	TimeOperator string
	// Now is the default of a timestamp column. Databases without one leave
	// it empty.
	Now string
	// BoolLiterals is set where true and false are literals.
	BoolLiterals bool
	// TextDefaultParens wraps the default of an unbounded text column.
	TextDefaultParens bool
	// SharedIndexNames is set if an index name can be used once per schema
	// rather than once per table.
	SharedIndexNames bool
	// IndexKeyBytes limits the size of an index key, 0 for no limit.
	// IndexCharBytes is what a character of a declared length counts, and
	// IndexTextLength the longest text column used in a table index.
	IndexKeyBytes, IndexCharBytes, IndexTextLength int
	// NoRestrict is set where RESTRICT has to be written as NO ACTION.
	NoRestrict bool
	// SingleCascade is set where a deletion may reach a table in one way only.
	SingleCascade bool
}

// Returning is a way to read rows back from the statement that wrote them.
type Returning uint8

const (
	// ReturningClause is a trailing RETURNING.
	ReturningClause Returning = iota
	// OutputClause is OUTPUT inserted.x or deleted.x.
	OutputClause
	// ReturningNone reads rows back with a second statement.
	ReturningNone
)

// Class is the meaning of a driver error.
type Class uint8

const (
	// Permanent errors are returned as they are.
	Permanent Class = iota
	// Unique is a violated unique index or primary key.
	Unique
	// Conflict is a deadlock or serialization failure: the statement or
	// transaction was rolled back and may succeed when it is run again.
	Conflict
	// Busy means that a lock was not granted, and nothing happened.
	Busy
	// NoTable means that a table does not exist.
	NoTable
	// Fatal is a permanent error that can end a transaction on the server.
	Fatal
)

// endsTx reports whether the transaction may be rolled back already.
func (c Class) endsTx() bool { return c == Conflict || c == Busy || c == Fatal }

// ColumnSpec is a column whose type a migration declares.
type ColumnSpec struct {
	*db.Column
	IDs db.IDs
	// IndexLength is the length a text column may have because of the table
	// indexes it belongs to, or 0 if it is in none.
	IndexLength int
	// Target is the declared type of the column that a foreign key references,
	// unless that is an id.
	Target string
}

// TableInfo describes a table of the live database.
type TableInfo struct {
	Schema, Name string
	// Virtual is a view or foreign table, which migrations leave alone.
	Virtual bool
	Columns []ColumnInfo
}

func (t *TableInfo) column(name string) *ColumnInfo {
	for i := range t.Columns {
		if t.Columns[i].Name == name {
			return &t.Columns[i]
		}
	}
	return nil
}

// ColumnInfo describes a column of the live database.
type ColumnInfo struct {
	Name, Type string
	Nullable   bool
	HasDefault bool // also set for identity and generated columns
	// Bytes is the maximal size of a value, or 0 if it is unlimited or
	// unknown.
	Bytes int64
}

// IndexInfo describes an index of the live database.
type IndexInfo struct {
	Schema, Table, Name string
	Columns             []string
	Unique              bool
	// Full is unset for an index that is partial, disabled, invalid, or that
	// covers an expression or a prefix of a column.
	Full bool
}
