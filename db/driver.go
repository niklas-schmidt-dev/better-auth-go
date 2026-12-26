package db

import (
	"context"
	"log/slog"
)

// Driver executes queries for one storage backend. Everything it receives is
// already resolved and validated: tables and columns are physical metadata,
// and values have the Go type of their column's Kind (string, int64, float64,
// bool, time.Time, []string, []int64, any for JSON) or are nil.
//
// Values:
//
//   - nil is SQL NULL. Times are UTC and already truncated to milliseconds,
//     and drivers return them the same way.
//   - A KindJSON value is anything encoding/json/v2 can marshal, including a
//     jsontext.Value. The driver marshals it. nil is SQL NULL, not JSON null.
//   - With [SerialIDs] the id column and every column that references an id
//     have KindInt. With [UUIDs] they stay KindString, also when the driver
//     stores them in a native uuid column; comparing such a column with a
//     string that is not a UUID matches nothing and is not an error.
//
// Predicates follow SQL on every backend: OpEq and OpNe with a nil value mean
// IS NULL and IS NOT NULL. Every other comparison is false when the column or
// the value is null, so OpNe and OpNotIn skip rows that hold NULL. OpIn with an
// empty list matches no row and OpNotIn with an empty list matches every row.
// Lists never contain nil. OpContains, OpHasPrefix and OpHasSuffix match their
// value literally. Without Fold, whether strings compare case-sensitively is up
// to the collation of the backend. Where NULL sorts is up to the backend too.
//
// Errors: a violated primary key or unique index matches [ErrUnique], a table that
// is missing [ErrNoTable], and a
// canceled context matches context.Canceled. A driver may report the error of a
// statement from the returned Rows instead of the call.
//
// Drivers must be safe for concurrent use.
type Driver interface {
	// Name identifies the backend: "postgres", "mysql", "sqlite", "mssql",
	// "mongodb" or "memory".
	Name() string

	// Insert stores one row and returns the requested columns of it, which
	// include values the database generated. Without Returning columns the
	// Rows may be nil. A column missing from Values is filled by the database
	// or NULL; with SerialIDs that is how an id is generated, while an id that
	// is present must be stored.
	Insert(ctx context.Context, q *Insert) (Rows, error)

	// Select returns matching rows. A non-nil Join is always one-to-one and
	// its columns follow the base columns in every row.
	//
	// The caller may run other statements while it reads the rows, also with a
	// single connection. The exception is a Limit of 1: such Rows are closed
	// first.
	Select(ctx context.Context, q *Select) (Rows, error)

	Count(ctx context.Context, t *Table, where []Cond) (int64, error)

	// Update changes matching rows. With One set it changes at most one and
	// returns its Returning columns; otherwise it returns only the count.
	// Relative assignments (Assign.Add) and the guard in Where are evaluated
	// atomically with the write. The count includes rows that already held the
	// new values. With One set, Returning is never empty, the count is ignored
	// and Rows holds the row as it is after the update; otherwise Rows is nil.
	// Where is never empty with One set.
	//
	// In a transaction an update locks all matching rows, or conflicts with
	// others that do the same, also where the values do not change.
	Update(ctx context.Context, q *Update) (Rows, int64, error)

	// Delete removes matching rows. With One set it removes at most one and
	// returns its Returning columns; concurrent callers never receive the
	// same row. The rules for Returning, Rows and the count are those of
	// Update.
	Delete(ctx context.Context, q *Delete) (Rows, int64, error)

	// Begin starts a transaction. Drivers without transactions return
	// ErrNoTransactions, and the Conn runs the work directly. The caller ends
	// the transaction with Commit or Rollback, also when ctx is canceled.
	Begin(ctx context.Context) (Tx, error)
}

// Tx is a Driver bound to an open transaction.
type Tx interface {
	Driver
	Commit(ctx context.Context) error
	// Rollback is a no-op after Commit.
	Rollback(ctx context.Context) error
}

// Rows iterates a result set. *sql.Rows and pgx.Rows satisfy it after a thin
// wrap. Scan receives one destination per requested column, in order: a
// pointer to the column's Go type or, for nullable columns, to a pointer.
//
//	KindString   *string    **string
//	KindInt      *int64     **int64
//	KindFloat    *float64   **float64
//	KindBool     *bool      **bool
//	KindTime     *time.Time **time.Time
//	KindStrings  *[]string  NULL sets it to nil, an empty array does not
//	KindInts     *[]int64   likewise
//	KindJSON     any pointer: the driver unmarshals the stored document into
//	             it with encoding/json/v2, and sets it to its zero value for
//	             NULL
//
// Close is idempotent and releases the connection, also before the last row.
type Rows interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
	Close() error
}

// Op is a comparison operator.
type Op uint8

const (
	OpEq Op = iota + 1
	OpNe
	OpLt
	OpLte
	OpGt
	OpGte
	OpIn
	OpNotIn
	OpContains
	OpHasPrefix
	OpHasSuffix
)

// Cond is one node of a WHERE clause. Either Group is set, or Column, Op and
// Value are. Top-level conditions are joined with AND.
type Cond struct {
	Column *Column
	Op     Op
	// Value is a scalar, or a []any for OpIn and OpNotIn.
	Value any
	// Fold compares strings case-insensitively.
	Fold bool

	Group []Cond
	// Or joins Group with OR instead of AND.
	Or bool
}

// Assign sets one column. With Add the value, an int64 or float64, is added to
// the current one, and NULL counts as zero.
type Assign struct {
	Column *Column
	Value  any
	Add    bool
}

// Order sorts by one column.
type Order struct {
	Column *Column
	Desc   bool
}

// Join is an inner join on equality of two columns.
type Join struct {
	Table   *Table
	Left    *Column // on the base table
	Right   *Column // on Table
	Columns []*Column
	Where   []Cond
}

type Insert struct {
	Table     *Table
	Values    []Assign
	Returning []*Column
}

type Select struct {
	Table   *Table
	Columns []*Column
	Where   []Cond
	Join    *Join
	OrderBy []Order
	Limit   int // 0 means no limit
	Offset  int
}

type Update struct {
	Table     *Table
	Set       []Assign
	Where     []Cond
	One       bool
	Returning []*Column
}

type Delete struct {
	Table     *Table
	Where     []Cond
	One       bool
	Returning []*Column
}

// Opener connects a backend to a resolved schema. It is the type of the
// Database configuration field. A Driver with work in the background is an
// io.Closer as well; closing it leaves the connections of the application open.
type Opener interface {
	Open(ctx context.Context, opts OpenOptions) (Driver, error)
}

// OpenOptions is the configuration a backend may need.
type OpenOptions struct {
	Schema Schema
	IDs    IDs
	Logger *slog.Logger
}

// Migrator is implemented by drivers that manage their own schema.
type Migrator interface {
	Driver
	// PlanMigration compares the live schema with the configured one.
	PlanMigration(ctx context.Context) (*Migration, error)
}

// SchemaWriter is implemented by openers of databases in which tables have to be
// created. It works without a connection.
type SchemaWriter interface {
	Opener
	// CreateStatements returns the statements that create the schema in an empty
	// database.
	CreateStatements(opts OpenOptions) ([]string, error)
}

// Migration is the set of statements that brings a database up to date.
type Migration struct {
	Statements []string
	// Unsafe lists changes that would corrupt or reject existing rows, such as
	// a required column without a default on a table that has rows. Apply
	// returns ErrUnsafeMigration while there are any.
	Unsafe []string
	// Problems lists drift that no statement repairs, such as a required
	// column that is never written, so that every insert into its table fails.
	Problems []string
	// Apply runs the statements, in one transaction where the backend allows
	// it.
	Apply func(ctx context.Context) error
}

// IDs selects how primary keys are generated.
type IDs struct {
	mode     idMode
	generate func(table string) string
}

type idMode uint8

const (
	idRandom idMode = iota
	idUUID
	idSerial
	idDatabase
	idCustom
)

var (
	// RandomIDs generates 32 random alphanumeric characters. It is the default.
	RandomIDs = IDs{}
	// UUIDs generates UUIDs and stores them in a native uuid column where the
	// database has one.
	UUIDs = IDs{mode: idUUID}
	// SerialIDs uses auto-incrementing integer columns. Models and the API
	// still expose ids as strings.
	SerialIDs = IDs{mode: idSerial}
	// DatabaseIDs leaves generation to a default defined in the database.
	DatabaseIDs = IDs{mode: idDatabase}
)

// Serial reports whether ids are auto-incrementing integers.
func (i IDs) Serial() bool { return i.mode == idSerial }

// UUID reports whether ids are UUIDs.
func (i IDs) UUID() bool { return i.mode == idUUID }

// Database reports whether a default in the database generates ids.
func (i IDs) Database() bool { return i.mode == idDatabase }

// Custom reports whether a function supplied by the application generates ids.
func (i IDs) Custom() bool { return i.mode == idCustom }

// CustomIDs calls generate with the schema key of the table for every insert.
func CustomIDs(generate func(table string) string) IDs {
	return IDs{mode: idCustom, generate: generate}
}
