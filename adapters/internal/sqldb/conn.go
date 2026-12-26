package sqldb

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Conn runs statements on a pool or in an open transaction.
type Conn interface {
	// Query runs a statement whose rows consist of cols. It fetches the first
	// row before it returns, so errors of the statement are returned here.
	Query(ctx context.Context, query string, args []any, cols []*db.Column) (db.Rows, error)
	Exec(ctx context.Context, query string, args []any) (Result, error)
}

// Result reports the effect of a statement.
type Result struct {
	Affected int64
	// InsertID is the generated id, on databases that report one. It is 0
	// otherwise.
	InsertID int64
}

// Pool is a Conn that can start transactions.
type Pool interface {
	Conn
	// Begin starts a transaction. single is set if it makes up one operation
	// of the driver rather than a transaction of the caller.
	Begin(ctx context.Context, single bool) (TxConn, error)
	// Buffer reports whether results must be read completely, because an open
	// one would block the statements that a caller runs for each row.
	Buffer() bool
}

// TxConn is an open transaction.
type TxConn interface {
	Conn
	Commit(ctx context.Context) error
	// Rollback is a no-op after Commit.
	Rollback(ctx context.Context) error
}

// SQLPool adapts a *sql.DB.
type SQLPool struct {
	DB *sql.DB
	// Isolation is the level of transactions, and SingleIsolation that of
	// single operations if Isolation is the default.
	Isolation, SingleIsolation sql.IsolationLevel
	// NoInsertID is set for drivers that do not support LastInsertId.
	NoInsertID bool
	// Statements prepares the queries, unless it is nil.
	Statements *Statements
	// Refused tells that a prepared statement did not run because the database
	// has no room for it or does not know it any more. It may be nil.
	Refused func(error) bool
}

func (p *SQLPool) Query(ctx context.Context, query string, args []any, cols []*db.Column) (db.Rows, error) {
	if e := p.Statements.get(ctx, query, false); e != nil {
		rows, err := e.stmt.QueryContext(ctx, args...)
		if !p.refused(e, err) {
			return newSQLRows(rows, err, cols)
		}
	}
	rows, err := p.DB.QueryContext(ctx, query, args...)
	return newSQLRows(rows, err, cols)
}

func (p *SQLPool) Exec(ctx context.Context, query string, args []any) (Result, error) {
	if e := p.Statements.get(ctx, query, false); e != nil {
		res, err := e.stmt.ExecContext(ctx, args...)
		if !p.refused(e, err) {
			return p.result(res, err)
		}
	}
	res, err := p.DB.ExecContext(ctx, query, args...)
	return p.result(res, err)
}

// refused ends the use of a statement. After true its query has to run as text.
func (p *SQLPool) refused(e *statement, err error) bool {
	refused := err != nil && p.Refused != nil && p.Refused(err)
	p.Statements.put(e, refused)
	return refused
}

func (p *SQLPool) result(res sql.Result, err error) (Result, error) {
	if err != nil {
		return Result{}, err
	}
	var out Result
	// DDL has no affected rows on some drivers, which is not a failure.
	out.Affected, _ = res.RowsAffected()
	if !p.NoInsertID {
		out.InsertID, _ = res.LastInsertId()
	}
	return out, nil
}

func (p *SQLPool) Buffer() bool { return p.DB.Stats().MaxOpenConnections == 1 }

// Close closes the prepared statements. The pool stays open.
func (p *SQLPool) Close() error { return p.Statements.Close() }

func (p *SQLPool) Begin(ctx context.Context, single bool) (TxConn, error) {
	p.Statements.Prepare(ctx)
	level := p.Isolation
	if single && level == sql.LevelDefault {
		level = p.SingleIsolation
	}
	conn, err := p.DB.Conn(ctx)
	if err != nil {
		return nil, err
	}
	tx, err := beginDetached(ctx, conn, &sql.TxOptions{Isolation: level})
	if err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	return &SQLTx{Pool: p, Conn: conn, Tx: tx}, nil
}

// beginDetached starts a transaction that does not end with ctx, but only when it
// is committed or rolled back. database/sql would roll it back in the background,
// where the driver of SQL Server gives the connection to the next caller before
// it has read the reply, and other drivers have to close it.
func beginDetached(ctx context.Context, conn *sql.Conn, opts *sql.TxOptions) (*sql.Tx, error) {
	inner, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, cancel)
	tx, err := conn.BeginTx(inner, opts)
	if stop() || err != nil {
		return tx, err
	}
	_ = tx.Rollback()
	_ = conn.Raw(func(any) error { return driver.ErrBadConn }) // closes it
	return nil, ctx.Err()
}

// SQLTx adapts an open transaction of a pool.
type SQLTx struct {
	Pool *SQLPool
	Conn *sql.Conn
	// Tx is nil if the transaction was started with SQL. Everything runs as text
	// then.
	Tx *sql.Tx
}

type sqlRunner interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// text returns what runs text. A broken connection would wait forever for the end
// of its Tx if it was used directly.
func (t *SQLTx) text() sqlRunner {
	if t.Tx != nil {
		return t.Tx
	}
	return t.Conn
}

func (t *SQLTx) prepared(ctx context.Context, query string) *statement {
	if t.Tx == nil {
		return nil
	}
	return t.Pool.Statements.get(ctx, query, true)
}

func (t *SQLTx) Query(ctx context.Context, query string, args []any, cols []*db.Column) (db.Rows, error) {
	if e := t.prepared(ctx, query); e != nil {
		rows, err := t.Tx.StmtContext(ctx, e.stmt).QueryContext(ctx, args...)
		if !t.Pool.refused(e, err) {
			return newSQLRows(rows, err, cols)
		}
	}
	rows, err := t.text().QueryContext(ctx, query, args...)
	return newSQLRows(rows, err, cols)
}

func (t *SQLTx) Exec(ctx context.Context, query string, args []any) (Result, error) {
	if e := t.prepared(ctx, query); e != nil {
		res, err := t.Tx.StmtContext(ctx, e.stmt).ExecContext(ctx, args...)
		if !t.Pool.refused(e, err) {
			return t.Pool.result(res, err)
		}
	}
	res, err := t.text().ExecContext(ctx, query, args...)
	return t.Pool.result(res, err)
}

func (t *SQLTx) Commit(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return errors.Join(err, t.Rollback(ctx))
	}
	defer t.Conn.Close()
	return t.Tx.Commit()
}

func (t *SQLTx) Rollback(ctx context.Context) error {
	defer t.Conn.Close()
	err := t.Tx.Rollback()
	if err == nil || errors.Is(err, sql.ErrTxDone) {
		return nil
	}
	// Without the connection, which some drivers close when a statement is
	// canceled, the server rolls back by itself.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if t.Conn.PingContext(ctx) != nil {
		return nil
	}
	_ = t.Conn.Raw(func(any) error { return driver.ErrBadConn }) // it may still be open
	return err
}

// newSQLRows takes the result of a query and fetches its first row.
func newSQLRows(rows *sql.Rows, err error, cols []*db.Column) (db.Rows, error) {
	if err != nil {
		return nil, err
	}
	out := &sqlRows{rows: rows, cols: cols}
	if out.peeked = rows.Next(); !out.peeked {
		if err := finish(rows); err != nil {
			return nil, err
		}
	}
	return out, nil
}
