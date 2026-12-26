package db

import "errors"

var (
	// ErrNotFound reports that no row matched a call that needs one.
	ErrNotFound = errors.New("db: no matching row")
	// ErrUnique reports a violated primary key or unique index. Drivers wrap
	// their native error so that errors.Is(err, ErrUnique) holds.
	ErrUnique = errors.New("db: unique constraint violated")
	// ErrNoTable reports that a table of the schema does not exist in the database,
	// because no migration has created it yet. SQL drivers wrap their native error
	// like for ErrUnique.
	ErrNoTable = errors.New("db: table does not exist")
	// ErrNoTransactions is returned by Driver.Begin of a backend that cannot
	// roll back.
	ErrNoTransactions = errors.New("db: driver has no transactions")
	// ErrTxConflict is returned by a driver when a transaction was aborted
	// for a transient reason and running it again from the start may succeed.
	// Conn.InTx does that a bounded number of times.
	ErrTxConflict = errors.New("db: transaction conflict")
	// ErrUnsafeMigration is returned by Migration.Apply when the plan holds
	// changes that need a manual step first.
	ErrUnsafeMigration = errors.New("db: unsafe migration")
)

var (
	// ErrUnknownTable reports a model that is not part of the schema.
	ErrUnknownTable = errors.New("unknown table")
	// ErrUnknownColumn reports a column that the table does not have.
	ErrUnknownColumn = errors.New("unknown column")
	// ErrNull reports a missing or nil value for a column that is not nullable.
	ErrNull = errors.New("value required")
	// ErrInvalidValue reports a value that does not fit its column.
	ErrInvalidValue = errors.New("invalid value")
	// ErrInvalidQuery reports a combination of query options that makes no
	// sense for the call.
	ErrInvalidQuery = errors.New("db: invalid query")
	// ErrEmptyWhere is returned by Update, UpdateAll, Delete and Take when no
	// condition is given. Pass Everything to mean the whole table.
	ErrEmptyWhere = errors.New("db: update or delete without a condition")
	// ErrEmptyUpdate is returned when an update would not set anything.
	ErrEmptyUpdate = errors.New("db: update sets no column")
	// ErrTxDone reports a context that outlived its transaction.
	ErrTxDone = errors.New("db: transaction has already ended")
)

// ColumnError names the table and column that Err is about. It matches
// [ErrUnknownColumn], [ErrNull] or [ErrInvalidValue]. The text never contains
// the value.
type ColumnError struct {
	Table  string // schema key
	Column string // logical name
	Err    error
}

func (e *ColumnError) Error() string { return "db: " + e.Table + "." + e.Column + ": " + e.Err.Error() }

func (e *ColumnError) Unwrap() error { return e.Err }
