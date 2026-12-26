// Package postgres stores Better Auth data in PostgreSQL.
//
//	pool, err := pgxpool.New(ctx, dsn)
//	auth, err := betterauth.New(ctx, betterauth.Config{Database: postgres.New(pool, postgres.Options{})})
//
// Tables are found through the search_path of the connection, or in
// [Options.Schema]. The drivers implement [db.Migrator] and [db.SchemaChecker].
//
// # Connection poolers
//
// pgx keeps prepared statements on each connection. PgBouncer 1.21 and later
// supports that in transaction mode. Older versions, and other poolers that hand
// every transaction to another connection, need
//
//	default_query_exec_mode=exec
//
// in the connection string. In that mode the search_path does not last either, so
// set Options.Schema.
package postgres

import (
	"context"
	"database/sql"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/internal/sqldb"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Options configures a [Database]. The zero value is ready to use.
type Options struct {
	// Schema keeps all tables in the named schema, independent of the
	// search_path. Migrations create it if needed.
	Schema string
	// Isolation is the isolation level of transactions. The default is that of
	// the server. Transactions that fail because of a stricter level are retried.
	Isolation sql.IsolationLevel
	// DisableTransactions runs the steps of an operation one after another, for
	// proxies that do not support transactions. A failure then leaves the
	// completed steps in place.
	DisableTransactions bool
}

func (o Options) shared() sqldb.Options {
	return sqldb.Options{Schema: o.Schema, NoTransactions: o.DisableTransactions, NativeUUID: true}
}

// Database is the adapter. It implements [db.SchemaWriter].
type Database struct {
	pool    *pgxpool.Pool
	sql     *sql.DB
	owned   bool // the pool was created by Open
	options Options
}

var _ db.SchemaWriter = (*Database)(nil)

// New returns an adapter that uses the pool. The caller closes the pool.
func New(pool *pgxpool.Pool, o Options) *Database { return &Database{pool: pool, options: o} }

// NewSQL returns an adapter for a database/sql driver, such as pgx/v5/stdlib or
// lib/pq. Prefer [New], which avoids the conversions of database/sql.
func NewSQL(pool *sql.DB, o Options) *Database { return &Database{sql: pool, options: o} }

// Open creates a connection pool for a connection string and returns an adapter
// that uses it. Connections are made on demand. Close the Database after the
// Auth that uses it.
func Open(dsn string, o Options) (*Database, error) {
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		return nil, err
	}
	return &Database{pool: pool, owned: true, options: o}, nil
}

// Open implements [db.Opener].
func (d *Database) Open(_ context.Context, opts db.OpenOptions) (db.Driver, error) {
	shared := d.options.shared()
	if d.sql != nil {
		return sqldb.New(dialect{}, &sqldb.SQLPool{DB: d.sql, Isolation: d.options.Isolation, NoInsertID: true}, opts, shared), nil
	}
	if d.pool == nil {
		return nil, errors.New("postgres: nil pool")
	}
	level, err := isoLevel(d.options.Isolation)
	if err != nil {
		return nil, err
	}
	return sqldb.New(dialect{}, &pgxPool{d.pool, pgx.TxOptions{IsoLevel: level}, d.pool.Stat().MaxConns() == 1}, opts, shared), nil
}

// CreateStatements implements [db.SchemaWriter]. The pool may be nil.
func (d *Database) CreateStatements(opts db.OpenOptions) ([]string, error) {
	return sqldb.CreateStatements(dialect{}, opts, d.options.shared())
}

// Pool returns the connection pool, or nil after [NewSQL].
func (d *Database) Pool() *pgxpool.Pool { return d.pool }

// Close waits for running queries and closes the pool that [Open] has created. A
// pool that was given to [New] or [NewSQL] stays open.
func (d *Database) Close() error {
	if d.owned {
		d.pool.Close()
	}
	return nil
}

func isoLevel(l sql.IsolationLevel) (pgx.TxIsoLevel, error) {
	switch l {
	case sql.LevelDefault:
		return "", nil
	case sql.LevelReadUncommitted:
		return pgx.ReadUncommitted, nil
	case sql.LevelReadCommitted:
		return pgx.ReadCommitted, nil
	case sql.LevelRepeatableRead, sql.LevelSnapshot:
		return pgx.RepeatableRead, nil
	case sql.LevelSerializable:
		return pgx.Serializable, nil
	}
	return "", errors.New("postgres: unsupported isolation level " + l.String())
}
