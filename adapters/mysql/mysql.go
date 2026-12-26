// Package mysql stores Better Auth data in MySQL 8.
//
//	database, err := sql.Open("mysql", "user:password@tcp(localhost:3306)/app?parseTime=true&interpolateParams=true")
//	auth, err := betterauth.New(ctx, betterauth.Config{Database: mysql.New(database, mysql.Options{})})
//
// Keep the loc parameter of the driver at its default, UTC, unless parseTime is
// set. A TypeScript server writes times in the time zone of its process: if it
// shares the database and does not run in UTC, set loc to its zone and
// parseTime=true.
//
// Queries that run repeatedly are prepared, so that each needs one round trip.
// With interpolateParams=true the others do as well.
//
// MySQL has no RETURNING. Writes that return a row lock it, write it and read
// it back in one transaction.
package mysql

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/go-sql-driver/mysql"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/internal/sqldb"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Options configures a [Database]. The zero value is ready to use.
type Options struct {
	// Isolation is the isolation level of transactions. The default is that of
	// the server.
	Isolation sql.IsolationLevel
	// DisableTransactions runs the steps of an operation one after another. A
	// failure then leaves the completed steps in place. Single writes that return
	// a row still use a transaction of their own.
	DisableTransactions bool
	// FoundRows states that the connection string sets clientFoundRows=true. Bulk
	// updates then take the number of matching rows from the server instead of
	// counting them first.
	FoundRows bool
	// PreparedStatements is how many statements are kept prepared on each
	// connection. The default is 128, and a negative number turns it off. Do that
	// for proxies that pin a connection to its client because of them, together
	// with interpolateParams=true.
	PreparedStatements int
}

func (o Options) shared() sqldb.Options {
	return sqldb.Options{NoTransactions: o.DisableTransactions, MatchedRows: o.FoundRows}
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
func (d *Database) Open(_ context.Context, opts db.OpenOptions) (db.Driver, error) {
	return sqldb.New(dialect{}, &sqldb.SQLPool{
		DB:        d.pool,
		Isolation: d.options.Isolation,
		// The locking reads of a single write would also lock gaps under
		// REPEATABLE READ, the default, and deadlock with inserts.
		SingleIsolation: sql.LevelReadCommitted,
		Statements:      sqldb.NewStatements(d.pool, d.options.PreparedStatements),
		Refused:         refused,
	}, opts, d.options.shared()), nil
}

// refused recognizes the errors of prepared statements that did not run.
func refused(err error) bool {
	e, ok := errors.AsType[*mysql.MySQLError](err)
	if !ok {
		return false
	}
	switch e.Number {
	case 1243, // ER_UNKNOWN_STMT_HANDLER, behind a proxy that changed the server
		1295, // ER_UNSUPPORTED_PS
		1461, // ER_MAX_PREPARED_STMT_COUNT_REACHED
		1615: // ER_NEED_REPREPARE
		return true
	}
	return false
}

// CreateStatements implements [db.SchemaWriter]. The pool may be nil.
func (d *Database) CreateStatements(opts db.OpenOptions) ([]string, error) {
	return sqldb.CreateStatements(dialect{}, opts, d.options.shared())
}

type dialect struct{}

func (dialect) Name() string { return "mysql" }

func (dialect) Syntax() sqldb.Syntax {
	return sqldb.Syntax{
		Quote:             '`',
		Param:             func(b []byte, _ int) []byte { return append(b, '?') },
		Returning:         sqldb.ReturningNone,
		NoLimit:           " LIMIT 18446744073709551615",
		ForUpdate:         " FOR UPDATE",
		EmptyInsert:       " () VALUES ()",
		AddColumn:         " add column ",
		Now:               "CURRENT_TIMESTAMP(3)",
		BoolLiterals:      true,
		TextDefaultParens: true,
		IndexKeyBytes:     3072,
		IndexCharBytes:    4,
		IndexTextLength:   191,
	}
}

func (dialect) Bind(v any) any { return sqldb.BindBits(v) }

func (dialect) Classify(err error) sqldb.Class {
	e, ok := errors.AsType[*mysql.MySQLError](err)
	if !ok {
		return sqldb.Permanent
	}
	switch e.Number {
	case 1062, 1586: // ER_DUP_ENTRY, ER_DUP_ENTRY_WITH_KEY_NAME
		return sqldb.Unique
	case 1213: // ER_LOCK_DEADLOCK
		return sqldb.Conflict
	case 1205: // ER_LOCK_WAIT_TIMEOUT
		return sqldb.Busy
	case 1146: // ER_NO_SUCH_TABLE
		return sqldb.NoTable
	}
	return sqldb.Permanent
}

func (dialect) ColumnType(c sqldb.ColumnSpec) string {
	if c.IsID() {
		if c.IDs.Serial() {
			return "integer"
		}
		return "varchar(36)"
	}
	switch c.Kind {
	case db.KindInt:
		if c.BigInt {
			return "bigint"
		}
		return "integer"
	case db.KindFloat:
		return "double"
	case db.KindBool:
		return "boolean"
	case db.KindTime:
		return "timestamp(3)"
	case db.KindJSON, db.KindStrings, db.KindInts:
		return "json"
	}
	switch {
	case c.IndexLength > 0:
		return sqldb.Varchar(c.IndexLength)
	case c.Unique:
		return "varchar(255)"
	case c.Target != "": // as long as the values of the other column
		return c.Target
	case c.Ref != nil:
		return "varchar(36)"
	case c.Sortable, c.Index:
		return "varchar(255)"
	}
	return "text"
}

func (dialect) PrimaryKey(ids db.IDs) string {
	if ids.Serial() {
		return "integer not null primary key auto_increment"
	}
	return "varchar(36) not null primary key"
}

func (dialect) Accepts(k db.Kind, reported string) bool {
	var types []string
	switch k {
	case db.KindString:
		types = []string{"varchar", "text", "uuid"}
	case db.KindInt, db.KindFloat:
		types = []string{"integer", "int", "bigint", "smallint", "decimal", "float", "double"}
	case db.KindBool:
		types = []string{"boolean", "tinyint"}
	case db.KindTime:
		types = []string{"timestamp", "datetime", "date"}
	default:
		types = []string{"json"}
	}
	return slices.Contains(types, reported)
}

func (dialect) DefaultSchema(context.Context, sqldb.Conn) (string, error) { return "", nil }

func (dialect) SearchPath(context.Context, sqldb.Conn) ([]string, error) { return []string{""}, nil }

const tablesQuery = `
SELECT c.table_name, t.table_type = 'VIEW', c.column_name, c.data_type, c.is_nullable = 'YES',
	c.column_default IS NOT NULL OR c.extra LIKE '%auto_increment%' OR c.extra LIKE '%generated%',
	c.character_octet_length
FROM information_schema.columns AS c
INNER JOIN information_schema.tables AS t ON t.table_schema = c.table_schema AND t.table_name = c.table_name
WHERE c.table_schema = COALESCE(NULLIF(?, ''), DATABASE())
ORDER BY c.table_name, c.ordinal_position`

func (dialect) Tables(ctx context.Context, c sqldb.Conn, schemas []string) ([]sqldb.TableInfo, error) {
	return sqldb.EachSchema(schemas, func(s string) ([]sqldb.TableInfo, error) {
		return sqldb.ReadTables(ctx, c, s, tablesQuery, s)
	})
}

const indexesQuery = `
SELECT table_name, index_name, column_name, non_unique = 0,
	sub_part IS NULL AND COALESCE(LOWER(comment) <> 'disabled', TRUE)
FROM information_schema.statistics
WHERE table_schema = COALESCE(NULLIF(?, ''), DATABASE())
ORDER BY table_name, index_name, seq_in_index`

func (dialect) Indexes(ctx context.Context, c sqldb.Conn, schemas []string) ([]sqldb.IndexInfo, error) {
	return sqldb.EachSchema(schemas, func(s string) ([]sqldb.IndexInfo, error) {
		return sqldb.ReadIndexes(ctx, c, s, indexesQuery, s)
	})
}

// Lock takes a named lock, because DDL commits the transaction.
func (dialect) Lock(ctx context.Context, c sqldb.Conn) (func(context.Context) error, error) {
	const name = "CONCAT('better-auth-', MD5(DATABASE()))"
	got, err := sqldb.ReadString(ctx, c, "SELECT GET_LOCK("+name+", 30)")
	if err == nil && got != "1" {
		err = errors.New("mysql: another migration is running")
	}
	return func(ctx context.Context) error {
		_, err := sqldb.ReadString(ctx, c, "SELECT RELEASE_LOCK("+name+")")
		return err
	}, err
}
