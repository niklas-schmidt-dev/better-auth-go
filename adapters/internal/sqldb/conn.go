package sqldb

import (
	"context"
	"database/sql"
	"errors"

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
}

func (p *SQLPool) Query(ctx context.Context, query string, args []any, cols []*db.Column) (db.Rows, error) {
	return SQLQuery(ctx, p.DB, query, args, cols)
}

func (p *SQLPool) Exec(ctx context.Context, query string, args []any) (Result, error) {
	return SQLExec(ctx, p.DB, query, args, !p.NoInsertID)
}

func (p *SQLPool) Buffer() bool { return p.DB.Stats().MaxOpenConnections == 1 }

func (p *SQLPool) Begin(ctx context.Context, single bool) (TxConn, error) {
	level := p.Isolation
	if single && level == sql.LevelDefault {
		level = p.SingleIsolation
	}
	tx, err := p.DB.BeginTx(ctx, &sql.TxOptions{Isolation: level})
	if err != nil {
		return nil, err
	}
	return &sqlTx{tx, !p.NoInsertID}, nil
}

type sqlTx struct {
	tx       *sql.Tx
	insertID bool
}

func (t *sqlTx) Query(ctx context.Context, query string, args []any, cols []*db.Column) (db.Rows, error) {
	return SQLQuery(ctx, t.tx, query, args, cols)
}

func (t *sqlTx) Exec(ctx context.Context, query string, args []any) (Result, error) {
	return SQLExec(ctx, t.tx, query, args, t.insertID)
}

func (t *sqlTx) Commit(context.Context) error { return t.tx.Commit() }

func (t *sqlTx) Rollback(context.Context) error {
	if err := t.tx.Rollback(); !errors.Is(err, sql.ErrTxDone) {
		return err
	}
	return nil
}

// SQLRunner is the common part of *sql.DB, *sql.Conn and *sql.Tx.
type SQLRunner interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// SQLQuery implements Conn.Query on database/sql.
func SQLQuery(ctx context.Context, r SQLRunner, query string, args []any, cols []*db.Column) (db.Rows, error) {
	rows, err := r.QueryContext(ctx, query, args...)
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

// SQLExec implements Conn.Exec on database/sql.
func SQLExec(ctx context.Context, r SQLRunner, query string, args []any, insertID bool) (Result, error) {
	res, err := r.ExecContext(ctx, query, args...)
	if err != nil {
		return Result{}, err
	}
	var out Result
	// DDL has no affected rows on some drivers, which is not a failure.
	out.Affected, _ = res.RowsAffected()
	if insertID {
		out.InsertID, _ = res.LastInsertId()
	}
	return out, nil
}
