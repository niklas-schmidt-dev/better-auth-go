// Package sqlite stores Better Auth data in SQLite. It works with any
// database/sql driver for SQLite 3.35 or later, such as modernc.org/sqlite and
// mattn/go-sqlite3.
//
//	database, err := sql.Open("sqlite", "file:auth.db?_pragma=journal_mode(wal)")
//	auth, err := betterauth.New(ctx, betterauth.Config{Database: sqlite.New(database)})
//
// Foreign keys are enforced for the statements of this package even if the
// connection has them turned off, which is the default of SQLite in Go. Turning
// them on in the connection string saves two statements per write. Writes of one
// Auth queue up instead of competing for the lock of the database.
//
// Every connection to an in-memory database would see an empty database of its
// own, so Open limits the pool to one connection in that case.
package sqlite

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/internal/sqldb"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Option configures the adapter.
type Option func(*options)

type options struct{ sqldb.Options }

// WithoutTransactions runs the steps of an operation one after another instead
// of in a transaction. A failure then leaves the completed steps in place.
func WithoutTransactions() Option { return func(o *options) { o.NoTransactions = true } }

// New returns an adapter that uses the pool. The caller closes the pool.
func New(database *sql.DB, opts ...Option) db.Opener {
	o := &opener{db: database}
	for _, opt := range opts {
		opt(&o.options)
	}
	return o
}

type opener struct {
	db *sql.DB
	options
}

func (o *opener) Open(ctx context.Context, opts db.OpenOptions) (db.Driver, error) {
	var file sql.NullString
	if err := o.db.QueryRowContext(ctx, "SELECT file FROM pragma_database_list WHERE name = 'main'").Scan(&file); err != nil {
		return nil, err
	}
	if file.String == "" {
		// The database lives as long as its connection.
		o.db.SetMaxOpenConns(1)
		o.db.SetMaxIdleConns(1)
		o.db.SetConnMaxLifetime(0)
		o.db.SetConnMaxIdleTime(0)
	}
	var enforced bool
	if err := o.db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&enforced); err != nil {
		return nil, err
	}
	var journal string
	if err := o.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journal); err != nil {
		return nil, err
	}
	shared := o.Options
	shared.WriteTx = true
	return sqldb.New(dialect{}, &pool{
		SQLPool: sqldb.SQLPool{DB: o.db},
		enforce: !enforced,
		wal:     strings.EqualFold(journal, "wal"),
		writer:  make(chan struct{}, 1),
	}, opts, shared), nil
}

// CreateStatements implements [db.SchemaWriter]. The pool may be nil.
func (o *opener) CreateStatements(opts db.OpenOptions) ([]string, error) {
	return sqldb.CreateStatements(dialect{}, opts, o.Options)
}

// pool starts transactions with BEGIN IMMEDIATE. A deferred transaction would
// fail when it writes after a read while another connection writes, and no busy
// timeout helps against that.
type pool struct {
	sqldb.SQLPool
	enforce bool // turn foreign keys on for each transaction
	wal     bool
	// writer is held by the one transaction that may write. SQLite has a single
	// writer anyway, but makes the others poll, which starves some of them.
	writer chan struct{}
}

// maxWait bounds the wait for another writer, in case the caller itself holds a
// transaction that this statement did not join.
const maxWait = 10 * time.Second

// Buffer is true without a write-ahead log. An open result would then keep a
// writer waiting, which in turn keeps the next reader out.
func (p *pool) Buffer() bool { return !p.wal || p.SQLPool.Buffer() }

func (p *pool) Begin(ctx context.Context, _ bool) (sqldb.TxConn, error) {
	timeout := time.NewTimer(maxWait)
	defer timeout.Stop()
	select {
	case p.writer <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timeout.C:
		return nil, errors.New("sqlite: timed out waiting for another transaction to end")
	}
	conn, err := p.DB.Conn(ctx)
	if err != nil {
		<-p.writer
		return nil, err
	}
	t := &tx{conn: conn, enforce: p.enforce, writer: p.writer}
	if p.enforce { // has no effect inside a transaction
		_, err = conn.ExecContext(ctx, "PRAGMA foreign_keys = ON")
	}
	if err == nil {
		_, err = conn.ExecContext(ctx, "BEGIN IMMEDIATE")
	}
	if err != nil {
		return nil, errors.Join(err, t.release(ctx))
	}
	return t, nil
}

type tx struct {
	conn    *sql.Conn
	enforce bool
	writer  chan struct{}
	done    bool
}

func (t *tx) Query(ctx context.Context, query string, args []any, cols []*db.Column) (db.Rows, error) {
	if t.done {
		return nil, sql.ErrTxDone
	}
	return sqldb.SQLQuery(ctx, t.conn, query, args, cols)
}

func (t *tx) Exec(ctx context.Context, query string, args []any) (sqldb.Result, error) {
	if t.done {
		return sqldb.Result{}, sql.ErrTxDone
	}
	return sqldb.SQLExec(ctx, t.conn, query, args, false)
}

func (t *tx) Commit(ctx context.Context) error {
	if t.done {
		return sql.ErrTxDone
	}
	start := time.Now()
	for {
		_, err := t.conn.ExecContext(ctx, "COMMIT")
		if err == nil {
			t.done = true
			return t.release(ctx)
		}
		// Without a write-ahead log a commit waits for readers. The
		// transaction stays open meanwhile.
		if (dialect{}).Classify(err) != sqldb.Busy || time.Since(start) > 5*time.Second || ctx.Err() != nil {
			return errors.Join(err, t.Rollback(ctx))
		}
		time.Sleep(time.Millisecond)
	}
}

func (t *tx) Rollback(ctx context.Context) error {
	if t.done {
		return nil
	}
	t.done = true
	ctx = context.WithoutCancel(ctx)
	_, err := t.conn.ExecContext(ctx, "ROLLBACK")
	if err != nil && strings.Contains(err.Error(), "no transaction is active") {
		err = nil // SQLite rolled back by itself, for example after an interrupt
	}
	if err != nil {
		// Never return a connection with an open transaction to the pool.
		_ = t.conn.Raw(func(any) error { return driver.ErrBadConn })
		err = errors.Join(err, t.conn.Close())
		<-t.writer
		return err
	}
	return t.release(ctx)
}

// release restores the connection and returns it to the pool.
func (t *tx) release(ctx context.Context) error {
	defer func() { <-t.writer }()
	var err error
	if t.enforce {
		_, err = t.conn.ExecContext(context.WithoutCancel(ctx), "PRAGMA foreign_keys = OFF")
	}
	return errors.Join(err, t.conn.Close())
}
