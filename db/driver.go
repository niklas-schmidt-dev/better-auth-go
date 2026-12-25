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
// Drivers must be safe for concurrent use.
type Driver interface {
	// Name identifies the backend: "postgres", "mysql", "sqlite", "mssql",
	// "mongodb" or "memory".
	Name() string

	// Insert stores one row and returns the requested columns of it, which
	// include values the database generated.
	Insert(ctx context.Context, q *Insert) (Rows, error)

	// Select returns matching rows. A non-nil Join is always one-to-one and
	// its columns follow the base columns in every row.
	Select(ctx context.Context, q *Select) (Rows, error)

	Count(ctx context.Context, t *Table, where []Cond) (int64, error)

	// Update changes matching rows. With One set it changes at most one and
	// returns its Returning columns; otherwise it returns only the count.
	// Relative assignments (Assign.Add) and the guard in Where are evaluated
	// atomically with the write.
	Update(ctx context.Context, q *Update) (Rows, int64, error)

	// Delete removes matching rows. With One set it removes at most one and
	// returns its Returning columns; concurrent callers never receive the
	// same row.
	Delete(ctx context.Context, q *Delete) (Rows, int64, error)

	// Begin starts a transaction. Drivers without transactions return
	// ErrNoTransactions, and the Conn runs the work directly.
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

// Assign sets one column. With Add the value is added to the current one.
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
// Database configuration field.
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

// Migration is the set of statements that brings a database up to date.
type Migration struct {
	Statements []string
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

// CustomIDs calls generate with the schema key of the table for every insert.
func CustomIDs(generate func(table string) string) IDs {
	return IDs{mode: idCustom, generate: generate}
}
