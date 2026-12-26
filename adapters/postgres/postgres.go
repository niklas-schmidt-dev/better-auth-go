// Package postgres stores Better Auth data in PostgreSQL.
//
//	pool, err := pgxpool.New(ctx, dsn)
//	auth, err := betterauth.New(ctx, betterauth.Config{Database: postgres.New(pool)})
//
// Tables are found through the search_path of the connection, or in the schema
// given with [WithSchema]. The drivers implement [db.Migrator] and
// [db.SchemaChecker].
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

// Option configures the adapter.
type Option func(*options)

type options struct {
	sqldb.Options
	isolation   sql.IsolationLevel
	emptySchema bool
}

// WithSchema keeps all tables in the named schema, independent of the
// search_path. Migrations create it if needed.
func WithSchema(name string) Option {
	return func(o *options) { o.Schema, o.emptySchema = name, name == "" }
}

// WithoutTransactions runs the steps of an operation one after another instead
// of in a transaction, for proxies that do not support transactions. A failure
// then leaves the completed steps in place.
func WithoutTransactions() Option { return func(o *options) { o.NoTransactions = true } }

// WithIsolationLevel sets the isolation level of transactions. The default is
// that of the server. Transactions that fail because of a stricter level are
// retried.
func WithIsolationLevel(level sql.IsolationLevel) Option {
	return func(o *options) { o.isolation = level }
}

func apply(opts []Option) options {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	o.NativeUUID = true
	return o
}

// New returns an adapter that uses the pool. The caller closes the pool.
func New(pool *pgxpool.Pool, opts ...Option) db.Opener {
	return &opener{pool: pool, options: apply(opts)}
}

// NewSQL returns an adapter for a database/sql driver, such as pgx/v5/stdlib or
// lib/pq. Prefer [New], which avoids the conversions of database/sql.
func NewSQL(database *sql.DB, opts ...Option) db.Opener {
	return &opener{sql: database, options: apply(opts)}
}

type opener struct {
	pool *pgxpool.Pool
	sql  *sql.DB
	options
}

func (o *opener) Open(_ context.Context, opts db.OpenOptions) (db.Driver, error) {
	if o.emptySchema {
		return nil, errors.New("postgres: WithSchema needs a name")
	}
	if o.sql != nil {
		return sqldb.New(dialect{}, &sqldb.SQLPool{DB: o.sql, Isolation: o.isolation, NoInsertID: true}, opts, o.Options), nil
	}
	if o.pool == nil {
		return nil, errors.New("postgres: nil pool")
	}
	level, err := isoLevel(o.isolation)
	if err != nil {
		return nil, err
	}
	return sqldb.New(dialect{}, &pgxPool{o.pool, pgx.TxOptions{IsoLevel: level}, o.pool.Stat().MaxConns() == 1}, opts, o.Options), nil
}

// CreateStatements implements [db.SchemaWriter]. The pool may be nil.
func (o *opener) CreateStatements(opts db.OpenOptions) ([]string, error) {
	return sqldb.CreateStatements(dialect{}, opts, o.Options)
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

// Database is an adapter that owns its connection pool. It implements
// [db.Opener] and io.Closer.
type Database struct {
	opener
}

// Open creates a connection pool for a connection string and returns an adapter
// that uses it. Connections are made on demand. Close the Database after the
// Auth that uses it.
func Open(dsn string, opts ...Option) (*Database, error) {
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		return nil, err
	}
	return &Database{opener{pool: pool, options: apply(opts)}}, nil
}

// Pool returns the connection pool.
func (d *Database) Pool() *pgxpool.Pool { return d.pool }

// Close waits for running queries and closes the pool.
func (d *Database) Close() error {
	d.pool.Close()
	return nil
}
