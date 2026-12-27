package sqldb

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Options configure a [Driver].
type Options struct {
	// Schema qualifies all tables that have no schema in their name.
	Schema string
	// NoTransactions makes Begin return db.ErrNoTransactions.
	NoTransactions bool
	// MatchedRows is set if the connection reports matched instead of changed
	// rows for an update. Only relevant without RETURNING.
	MatchedRows bool
	// NativeUUID is set if the database has a uuid type.
	NativeUUID bool
	// WriteTx runs every write in a transaction.
	WriteTx bool
}

// config is what a Driver shares with its transactions.
type config struct {
	Options
	dialect Dialect
	syntax  Syntax
	schema  db.Schema
	ids     db.IDs
	log     *slog.Logger

	// uuids are the native uuid columns of the live database, once they are known.
	uuids *atomic.Pointer[uuidColumns]
}

type columnKey struct{ table, column string }

type uuidColumns struct {
	columns map[columnKey]bool
	// complete is unset while tables are missing, because their migration is
	// still to come.
	complete bool
}

var noUUIDs = map[columnKey]bool{}

// split separates the schema from a table name. A name may carry its own
// schema ("auth.user").
func (c *config) split(name string) (schema, table string) {
	if schema, table, ok := strings.Cut(name, "."); ok {
		return schema, table
	}
	return c.Schema, name
}

// Driver implements db.Driver, db.Migrator and db.SchemaChecker.
type Driver struct {
	runner
	pool Pool
}

// New returns a driver for the pool.
func New(d Dialect, pool Pool, o db.OpenOptions, opts Options) *Driver {
	log := o.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	c := &config{Options: opts, dialect: d, syntax: d.Syntax(), schema: o.Schema, ids: o.IDs, log: log, uuids: new(atomic.Pointer[uuidColumns])}
	return &Driver{runner: runner{config: c, conn: pool, pool: pool}, pool: pool}
}

// Close releases what the driver keeps on the server. The connections stay open.
func (d *Driver) Close() error {
	if c, ok := d.pool.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

// Begin starts a transaction.
func (d *Driver) Begin(ctx context.Context) (db.Tx, error) {
	if d.NoTransactions {
		return nil, db.ErrNoTransactions
	}
	var tx TxConn
	err := d.retry(ctx, func() (err error) {
		tx, err = d.pool.Begin(ctx, false)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &txDriver{runner{config: d.config, conn: tx, broken: new(atomic.Pointer[error])}, tx}, nil
}

type txDriver struct {
	runner
	tx TxConn
}

func (t *txDriver) Begin(context.Context) (db.Tx, error) {
	return nil, errors.New("sqldb: transaction already started")
}

func (t *txDriver) Commit(ctx context.Context) error {
	if err := t.broken.Load(); err != nil {
		return errors.Join(*err, t.tx.Rollback(ctx))
	}
	return t.wrap(ctx, t.tx.Commit(ctx))
}

func (t *txDriver) Rollback(ctx context.Context) error { return t.tx.Rollback(ctx) }

// runner executes queries on a pool, or in a transaction if pool is nil.
type runner struct {
	*config
	conn Conn
	pool Pool
	// broken holds the error that ended a transaction on the server. MySQL and
	// SQLite would run the statements that follow on their own and commit them,
	// so none may be sent.
	broken *atomic.Pointer[error]
}

// inTx runs an operation in the transaction of the runner.
func (r *runner) inTx(ctx context.Context, op func() error) error {
	if err := r.broken.Load(); err != nil {
		return *err
	}
	raw := op()
	err := r.wrap(ctx, raw)
	if raw != nil && (ctx.Err() != nil || r.dialect.Classify(raw).endsTx()) {
		r.broken.Store(&err)
	}
	return err
}

func (r *runner) Name() string { return r.dialect.Name() }

// uniqueError hides the message of the driver, which on some databases quotes
// the duplicate value.
type uniqueError struct{ err error }

func (e *uniqueError) Error() string   { return db.ErrUnique.Error() }
func (e *uniqueError) Unwrap() []error { return []error{db.ErrUnique, e.err} }

// wrap maps a driver error to the errors of package db.
func (r *runner) wrap(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if cause := ctx.Err(); cause != nil {
		if errors.Is(err, cause) {
			return err
		}
		return fmt.Errorf("%w: %w", cause, err)
	}
	switch r.dialect.Classify(err) {
	case Unique:
		return &uniqueError{err}
	case NoTable:
		return fmt.Errorf("%w: %w", db.ErrNoTable, err)
	case Conflict, Busy:
		return fmt.Errorf("%w: %w", db.ErrTxConflict, err)
	}
	return err
}

const (
	maxAttempts = 8
	maxBusyWait = 5 * time.Second
	// prefetchRows is the size up to which a read that takes locks can be
	// retried. Larger results are streamed from there on.
	prefetchRows = 256
)

// retry runs a single operation again after a deadlock, a serialization
// failure or a refused lock. That is safe because the database has rolled it
// back completely. In a transaction the caller has to start over instead.
func (r *runner) retry(ctx context.Context, op func() error) error {
	if r.pool == nil {
		return r.inTx(ctx, op)
	}
	start := time.Now()
	for attempt := 1; ; attempt++ {
		err := op()
		if err == nil {
			return nil
		}
		again := false
		if ctx.Err() == nil {
			switch r.dialect.Classify(err) {
			case Conflict:
				again = attempt < maxAttempts
			case Busy:
				again = time.Since(start) < maxBusyWait
			}
		}
		if !again {
			return r.wrap(ctx, err)
		}
		pause := time.Millisecond << min(attempt, 6)
		select {
		case <-time.After(pause/2 + rand.N(pause)):
		case <-ctx.Done():
			return r.wrap(ctx, err)
		}
	}
}

// atomic runs several statements as one operation: in the transaction of the
// runner, or in one of its own that is retried like a single statement.
func (r *runner) atomic(ctx context.Context, op func(Conn) error) error {
	if r.pool == nil {
		return r.inTx(ctx, func() error { return op(r.conn) })
	}
	return r.retry(ctx, func() error {
		tx, err := r.pool.Begin(ctx, true)
		if err != nil {
			return err
		}
		defer tx.Rollback(context.WithoutCancel(ctx))
		if err := op(tx); err != nil {
			return err
		}
		return tx.Commit(ctx)
	})
}

// write runs a single writing statement.
func (r *runner) write(ctx context.Context, op func(Conn) error) error {
	if r.WriteTx {
		return r.atomic(ctx, op)
	}
	return r.retry(ctx, func() error { return op(r.conn) })
}

// queryAll runs a statement and reads its whole result. Errors that a database
// reports late, for example at the end of the implicit transaction, are
// returned here.
func queryAll(ctx context.Context, c Conn, b *builder, cols []*db.Column) (*buffered, error) {
	if b.err != nil {
		return nil, b.err
	}
	rows, err := c.Query(ctx, string(b.b), b.args, cols)
	if err != nil {
		return nil, err
	}
	return buffer(rows, cols)
}

func execute(ctx context.Context, c Conn, b *builder) (Result, error) {
	if b.err != nil {
		return Result{}, b.err
	}
	return c.Exec(ctx, string(b.b), b.args)
}

func (r *runner) Select(ctx context.Context, q *db.Select) (db.Rows, error) {
	cols := q.Columns
	if q.Join != nil {
		cols = slices.Concat(q.Columns, q.Join.Columns)
		if err := r.loadUUIDs(ctx, q.Join.Where); err != nil {
			return nil, err
		}
	}
	if err := r.loadUUIDs(ctx, q.Where); err != nil {
		return nil, err
	}
	b := r.statement(q.Table).selectRows(q)
	if b.err != nil {
		return nil, b.err
	}
	stmt := string(b.b)
	var rows db.Rows
	err := r.retry(ctx, func() (err error) {
		rows, err = r.conn.Query(ctx, stmt, b.args, cols)
		switch {
		case err != nil:
		case r.pool == nil, q.Limit != 1 && r.pool.Buffer():
			// The connection must be free for the statements a caller runs
			// while it iterates, which it does not do for a single row.
			rows, err = asRows(buffer(rows, cols))
		case r.syntax.LockingReads:
			// The error can come after any row, and there is no second attempt
			// once the caller has seen one.
			first, done, ferr := prefetch(rows, cols, prefetchRows)
			if err = ferr; err == nil && done {
				rows = first
			} else if err == nil {
				rows = &continued{first: first, rest: rows}
			}
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if _, ok := rows.(*buffered); ok {
		return rows, nil
	}
	return mapped{rows, func(err error) error { return r.wrap(ctx, err) }}, nil
}

// asRows avoids a non-nil interface around a nil result.
func asRows(b *buffered, err error) (db.Rows, error) {
	if err != nil {
		return nil, err
	}
	return b, nil
}

var countColumn = []*db.Column{{Name: "count", Kind: db.KindInt}}

func (r *runner) Count(ctx context.Context, t *db.Table, where []db.Cond) (n int64, err error) {
	if err := r.loadUUIDs(ctx, where); err != nil {
		return 0, err
	}
	b := r.statement(t).str("SELECT COUNT(*) FROM ").tableName(t.Name).where(where)
	err = r.retry(ctx, func() error {
		n, err = count(ctx, r.conn, b)
		return err
	})
	return n, err
}

func count(ctx context.Context, c Conn, b *builder) (n int64, err error) {
	res, err := queryAll(ctx, c, b, countColumn)
	if err != nil {
		return 0, err
	}
	if !res.Next() {
		return 0, errors.New("sqldb: count returned no row")
	}
	return n, res.Scan(&n)
}

func (r *runner) Insert(ctx context.Context, q *db.Insert) (db.Rows, error) {
	b := r.statement(q.Table).insert(q, q.Returning)
	if r.syntax.IdentityInsert && r.ids.Serial() && assigned(q.Values, "id") != nil {
		b.identityInsert(q.Table)
	}
	if len(q.Returning) == 0 {
		return nil, r.write(ctx, func(c Conn) error {
			_, err := execute(ctx, c, b)
			return err
		})
	}
	var rows *buffered
	op := func(c Conn) (err error) {
		rows, err = queryAll(ctx, c, b, q.Returning)
		return err
	}
	if r.syntax.Returning == ReturningNone {
		return asRows(rows, r.atomic(ctx, func(c Conn) (err error) {
			rows, err = r.insertAndRead(ctx, c, q, b)
			return err
		}))
	}
	err := r.write(ctx, op)
	return asRows(rows, err)
}

func assigned(values []db.Assign, name string) any {
	for _, a := range values {
		if a.Column.Name == name {
			return a.Value
		}
	}
	return nil
}

// insertAndRead inserts a row and finds it again: by the id that was stored or
// generated, by a unique column, or by all of its values if that identifies
// exactly one row.
func (r *runner) insertAndRead(ctx context.Context, c Conn, q *db.Insert, insert *builder) (*buffered, error) {
	res, err := execute(ctx, c, insert)
	if err != nil {
		return nil, err
	}
	read := func(limit int, conds ...db.Cond) (*buffered, error) {
		b := r.statement(q.Table).
			selectRows(&db.Select{Table: q.Table, Columns: q.Returning, Where: conds, Limit: limit}).str(r.syntax.ForUpdate)
		return queryAll(ctx, c, b, q.Returning)
	}
	id := assigned(q.Values, "id")
	if id == nil && r.ids.Serial() {
		if res.InsertID == 0 {
			return nil, fmt.Errorf("sqldb: the id column of table %q must be AUTO_INCREMENT with serial ids", q.Table.Name)
		}
		id = res.InsertID
	}
	if id != nil {
		return read(1, db.Cond{Column: idColumn(q.Table), Op: db.OpEq, Value: id})
	}
	all := make([]db.Cond, len(q.Values))
	for i, a := range q.Values {
		all[i] = db.Cond{Column: a.Column, Op: db.OpEq, Value: a.Value}
		if a.Column.Unique && a.Value != nil {
			return read(1, all[i])
		}
	}
	rows, err := read(2, all...)
	if err == nil && rows.len() != 1 {
		return nil, fmt.Errorf("sqldb: cannot identify the row inserted into %q: let the library generate ids or use serial ids", q.Table.Name)
	}
	return rows, err
}

func (r *runner) Update(ctx context.Context, q *db.Update) (db.Rows, int64, error) {
	if err := r.loadUUIDs(ctx, q.Where); err != nil {
		return nil, 0, err
	}
	returning := q.Returning
	if !q.One {
		returning = nil
	}
	if r.syntax.Returning == ReturningNone && (q.One || !r.MatchedRows) {
		return r.updateLocked(ctx, q)
	}
	b := r.statement(q.Table).update(q.Table, q.Set, q.Where, q.One, returning)
	return r.returned(ctx, b, returning)
}

func (r *runner) Delete(ctx context.Context, q *db.Delete) (db.Rows, int64, error) {
	if err := r.loadUUIDs(ctx, q.Where); err != nil {
		return nil, 0, err
	}
	returning := q.Returning
	if !q.One {
		returning = nil
	}
	if r.syntax.Returning == ReturningNone && q.One {
		return r.deleteLocked(ctx, q)
	}
	b := r.statement(q.Table).delete(q.Table, q.Where, q.One, returning)
	return r.returned(ctx, b, returning)
}

// returned runs a write that returns either rows or a count.
func (r *runner) returned(ctx context.Context, b *builder, cols []*db.Column) (db.Rows, int64, error) {
	var (
		rows *buffered
		n    int64
	)
	err := r.write(ctx, func(c Conn) (err error) {
		if len(cols) == 0 {
			var res Result
			res, err = execute(ctx, c, b)
			n = res.Affected
			return err
		}
		rows, err = queryAll(ctx, c, b, cols)
		return err
	})
	if err != nil || rows == nil {
		return nil, n, err
	}
	return rows, int64(rows.len()), nil
}

// updateLocked updates without RETURNING. It locks the matching rows first, so
// that the predicate holds until the write and the number of matches is known
// even where the server only counts rows that changed.
func (r *runner) updateLocked(ctx context.Context, q *db.Update) (db.Rows, int64, error) {
	var (
		rows *buffered
		n    int64
	)
	err := r.atomic(ctx, func(c Conn) (err error) {
		rows, n = nil, 0
		if !q.One {
			lock := r.statement(q.Table).
				str("SELECT COUNT(*) FROM ").tableName(q.Table.Name).where(q.Where).str(r.syntax.ForUpdate)
			if n, err = count(ctx, c, lock); err != nil || n == 0 {
				return err
			}
			res, err := execute(ctx, c, r.statement(q.Table).update(q.Table, q.Set, q.Where, false, nil))
			n = max(n, res.Affected) // rows can be added in the meantime
			return err
		}
		target, err := r.lockOne(ctx, c, q.Table, q.Where, nil)
		if err != nil || target.len() == 0 {
			rows = &buffered{cols: q.Returning}
			return err
		}
		n = 1
		byID := db.Cond{Column: idColumn(q.Table), Op: db.OpEq, Value: target.first(0)}
		update := r.statement(q.Table).update(q.Table, q.Set, []db.Cond{byID}, false, nil)
		if _, err := execute(ctx, c, update); err != nil {
			return err
		}
		if id := assigned(q.Set, "id"); id != nil {
			byID.Value = id
		}
		rows, err = r.lockOne(ctx, c, q.Table, []db.Cond{byID}, q.Returning)
		if err == nil {
			rows.drop()
		}
		return err
	})
	if err != nil {
		return nil, 0, err
	}
	if !q.One {
		return nil, n, nil
	}
	return rows, n, nil
}

// lockOne selects and locks one matching row. The id follows the requested
// columns.
func (r *runner) lockOne(ctx context.Context, c Conn, t *db.Table, where []db.Cond, cols []*db.Column) (*buffered, error) {
	cols = append(slices.Clone(cols), idColumn(t))
	b := r.statement(t).
		selectRows(&db.Select{Table: t, Columns: cols, Where: where, Limit: 1}).str(r.syntax.ForUpdate)
	return queryAll(ctx, c, b, cols)
}

// deleteLocked reads, locks and deletes one row without RETURNING. Callers that
// wait for the lock find the row gone.
func (r *runner) deleteLocked(ctx context.Context, q *db.Delete) (db.Rows, int64, error) {
	var rows *buffered
	err := r.atomic(ctx, func(c Conn) (err error) {
		rows, err = r.lockOne(ctx, c, q.Table, q.Where, q.Returning)
		if err != nil {
			return err
		}
		n := rows.len()
		id := any(nil)
		if n > 0 {
			id = rows.first(len(q.Returning))
		}
		rows.drop()
		if n == 0 {
			return nil
		}
		b := r.statement(q.Table).
			delete(q.Table, []db.Cond{{Column: idColumn(q.Table), Op: db.OpEq, Value: id}}, false, nil)
		_, err = execute(ctx, c, b)
		return err
	})
	if err != nil {
		return nil, 0, err
	}
	return rows, int64(rows.len()), nil
}

// loadUUIDs finds out which columns are native uuid columns once a predicate
// compares an id with other text. That text must not reach a uuid column, but
// has to be compared if the column was created as text.
//
// The first statements may look at the same time. None waits for another, which
// could need the very connection that a transaction holds here.
func (r *runner) loadUUIDs(ctx context.Context, where []db.Cond) error {
	if !r.NativeUUID || !r.ids.UUID() || !hasOtherID(where) {
		return nil
	}
	if live := r.uuids.Load(); live != nil && live.complete {
		return nil
	}
	tables, err := r.liveTables(ctx, r.conn)
	if err != nil {
		return r.wrap(ctx, err)
	}
	live := &uuidColumns{columns: map[columnKey]bool{}, complete: true}
	for _, t := range r.schema {
		found := tables[t.Name]
		if found == nil {
			live.complete = live.complete && t.Unmanaged
			continue
		}
		for _, c := range found.Columns {
			if c.Type == "uuid" {
				live.columns[columnKey{t.Name, c.Name}] = true
			}
		}
	}
	for {
		known := r.uuids.Load()
		if known != nil && known.complete || r.uuids.CompareAndSwap(known, live) {
			return nil
		}
	}
}

func hasOtherID(where []db.Cond) bool {
	return slices.ContainsFunc(where, func(c db.Cond) bool {
		if c.Column == nil {
			return hasOtherID(c.Group)
		}
		if !c.Column.IsID() {
			return false
		}
		other := func(v any) bool { s, ok := v.(string); return ok && !validUUID(s) }
		if list, ok := c.Value.([]any); ok {
			return slices.ContainsFunc(list, other)
		}
		return other(c.Value)
	})
}
