// Package sqlite stores Better Auth data in SQLite. It works with any
// database/sql driver for SQLite 3.35 or later, such as modernc.org/sqlite and
// mattn/go-sqlite3.
//
//	database, err := sql.Open("sqlite", "file:auth.db?_pragma=journal_mode(wal)&_pragma=foreign_keys(1)")
//	auth, err := betterauth.New(ctx, betterauth.Config{Database: sqlite.New(database, sqlite.Options{})})
//
// Foreign keys are enforced for the statements of this package even if the
// connection has them turned off, which is the default of SQLite. Turn them on in
// the connection string (_foreign_keys=on for mattn/go-sqlite3): changing the
// setting for every write makes SQLite compile all statements again, and a write
// takes about two thirds longer. Writes of one Auth queue up instead of competing
// for the lock of the database.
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

// Options configures a [Database]. The zero value is ready to use.
type Options struct {
	// DisableTransactions runs the steps of an operation one after another. A
	// failure then leaves the completed steps in place.
	DisableTransactions bool
	// PreparedStatements is how many statements are kept prepared on each
	// connection. The default is 128, and a negative number turns it off.
	PreparedStatements int
}

func (o Options) shared() sqldb.Options {
	return sqldb.Options{NoTransactions: o.DisableTransactions, WriteTx: true}
}

// Database is the adapter. It implements [db.SchemaWriter].
type Database struct {
	pool    *sql.DB
	options Options
}

var _ db.SchemaWriter = (*Database)(nil)

// New returns an adapter that uses the pool. The caller closes the pool.
func New(pool *sql.DB, o Options) *Database { return &Database{pool, o} }

// Open implements [db.Opener].
func (d *Database) Open(ctx context.Context, opts db.OpenOptions) (db.Driver, error) {
	var file sql.NullString
	if err := d.pool.QueryRowContext(ctx, "SELECT file FROM pragma_database_list WHERE name = 'main'").Scan(&file); err != nil {
		return nil, err
	}
	if file.String == "" {
		// The database lives as long as its connection.
		d.pool.SetMaxOpenConns(1)
		d.pool.SetMaxIdleConns(1)
		d.pool.SetConnMaxLifetime(0)
		d.pool.SetConnMaxIdleTime(0)
	}
	var enforced bool
	if err := d.pool.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&enforced); err != nil {
		return nil, err
	}
	var journal string
	if err := d.pool.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journal); err != nil {
		return nil, err
	}
	return sqldb.New(dialect{}, &pool{
		SQLPool: sqldb.SQLPool{DB: d.pool, NoInsertID: true, Statements: sqldb.NewStatements(d.pool, d.options.PreparedStatements)},
		enforce: !enforced,
		wal:     strings.EqualFold(journal, "wal"),
		writer:  make(chan struct{}, 1),
	}, opts, d.options.shared()), nil
}

// CreateStatements implements [db.SchemaWriter]. The pool may be nil.
func (d *Database) CreateStatements(opts db.OpenOptions) ([]string, error) {
	return sqldb.CreateStatements(dialect{}, opts, d.options.shared())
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
	p.Statements.Prepare(ctx)
	timeout := time.NewTimer(maxWait)
	defer timeout.Stop()
	select {
	case p.writer <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timeout.C:
		return nil, errors.New("sqlite: timed out waiting for another transaction to end")
	}
	t, err := p.begin(ctx)
	if err != nil {
		<-p.writer
		return nil, err
	}
	return t, nil
}

func (p *pool) begin(ctx context.Context) (*tx, error) {
	conn, err := p.DB.Conn(ctx)
	if err != nil {
		return nil, err
	}
	t := &tx{SQLTx: sqldb.SQLTx{Pool: &p.SQLPool, Conn: conn}, pool: p}
	if p.enforce {
		// It has no effect inside a transaction. SQLite compiles every statement
		// again after a change of the setting, so prepared ones are no use here.
		_, err = conn.ExecContext(ctx, "PRAGMA foreign_keys = ON")
	} else {
		// Prepared statements need a transaction of database/sql. The deferred one
		// that the driver starts, which waits for nobody, is replaced right away.
		// It must not end with ctx: that happens at any time and may close the
		// connection, and with it a database in memory.
		if t.Tx, err = conn.BeginTx(context.WithoutCancel(ctx), nil); err == nil {
			_, err = t.Exec(ctx, "COMMIT", nil)
		}
	}
	if err == nil {
		_, err = t.Exec(ctx, "BEGIN IMMEDIATE", nil)
	}
	if err != nil {
		return nil, errors.Join(err, t.end(ctx, false))
	}
	return t, nil
}

type tx struct {
	sqldb.SQLTx
	pool *pool
	done bool
}

func (t *tx) Query(ctx context.Context, query string, args []any, cols []*db.Column) (db.Rows, error) {
	if t.done {
		return nil, sql.ErrTxDone
	}
	return t.SQLTx.Query(ctx, query, args, cols)
}

func (t *tx) Exec(ctx context.Context, query string, args []any) (sqldb.Result, error) {
	if t.done {
		return sqldb.Result{}, sql.ErrTxDone
	}
	return t.SQLTx.Exec(ctx, query, args)
}

func (t *tx) Commit(ctx context.Context) error {
	if t.done {
		return sql.ErrTxDone
	}
	err := t.commit(ctx)
	return errors.Join(err, t.release(ctx, err == nil))
}

func (t *tx) commit(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if t.pool.wal && t.Tx != nil {
		return t.Tx.Commit()
	}
	start := time.Now()
	for {
		_, err := t.Exec(ctx, "COMMIT", nil)
		// Without a write-ahead log a commit waits for readers. The
		// transaction stays open meanwhile.
		if err == nil || (dialect{}).Classify(err) != sqldb.Busy || time.Since(start) > 5*time.Second || ctx.Err() != nil {
			return err
		}
		time.Sleep(time.Millisecond)
	}
}

func (t *tx) Rollback(ctx context.Context) error {
	if t.done {
		return nil
	}
	return t.release(ctx, false)
}

// release ends the transaction and lets the next one start.
func (t *tx) release(ctx context.Context, committed bool) error {
	t.done = true
	defer func() { <-t.pool.writer }()
	return t.end(ctx, committed)
}

// end rolls back what is not committed, restores the connection and returns it to
// the pool.
func (t *tx) end(ctx context.Context, committed bool) error {
	ctx = context.WithoutCancel(ctx)
	err := sql.ErrTxDone
	if t.Tx != nil {
		err = t.Tx.Rollback() // tells database/sql about a commit in SQL, too
	}
	if !committed && errors.Is(err, sql.ErrTxDone) {
		_, err = t.Conn.ExecContext(ctx, "ROLLBACK")
	}
	// SQLite rolls back by itself in some cases, for example after an interrupt.
	if committed || err != nil && strings.Contains(err.Error(), "no transaction is active") {
		err = nil
	}
	if err != nil {
		// Never return a connection with an open transaction to the pool.
		_ = t.Conn.Raw(func(any) error { return driver.ErrBadConn })
	} else if t.pool.enforce {
		_, err = t.Conn.ExecContext(ctx, "PRAGMA foreign_keys = OFF")
	}
	return errors.Join(err, t.Conn.Close())
}
