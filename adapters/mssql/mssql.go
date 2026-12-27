// Package mssql stores Better Auth data in Microsoft SQL Server.
//
//	database, err := sql.Open("sqlserver", "sqlserver://user:password@localhost:1433?database=app")
//	auth, err := betterauth.New(ctx, betterauth.Config{Database: mssql.New(database, mssql.Options{})})
//
// Migrations declare text columns as varchar, like the TypeScript version. They
// only hold characters of the code page of the database collation, so use a
// UTF-8 collation such as Latin1_General_100_CI_AS_SC_UTF8 if names can contain
// others.
//
// By default reads wait for writers and can deadlock with them, which this
// package answers with a retry. READ_COMMITTED_SNAPSHOT ON avoids that.
package mssql

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strconv"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/internal/sqldb"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Options configures a [Database]. The zero value is ready to use.
type Options struct {
	// Isolation is the isolation level of transactions. The default is that of
	// the server.
	Isolation sql.IsolationLevel
	// DisableTransactions runs the steps of an operation one after another. A
	// failure then leaves the completed steps in place.
	DisableTransactions bool
}

func (o Options) shared() sqldb.Options { return sqldb.Options{NoTransactions: o.DisableTransactions} }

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
	// Preparing statements would not help. The driver sends the text either way,
	// and the server finds the plan by it.
	return sqldb.New(dialect{}, &sqldb.SQLPool{DB: d.pool, Isolation: d.options.Isolation, NoInsertID: true}, opts, d.options.shared()), nil
}

// CreateStatements implements [db.SchemaWriter]. The pool may be nil.
func (d *Database) CreateStatements(opts db.OpenOptions) ([]string, error) {
	return sqldb.CreateStatements(dialect{}, opts, d.options.shared())
}

type dialect struct{}

func (dialect) Name() string { return "mssql" }

func (dialect) Syntax() sqldb.Syntax {
	return sqldb.Syntax{
		Quote:           '"',
		Param:           func(b []byte, n int) []byte { return strconv.AppendInt(append(b, "@p"...), int64(n), 10) },
		Returning:       sqldb.OutputClause,
		Top:             true,
		LikeClass:       true,
		CastASCII:       true,
		MaxArgs:         2098, // of 2100, since the driver needs two for the call
		JSONRows:        jsonRows,
		LockingReads:    true,
		EmptyInsert:     " DEFAULT VALUES",
		IdentityInsert:  true,
		AddColumn:       " add ",
		NullsCollide:    true,
		Now:             "CURRENT_TIMESTAMP",
		IndexKeyBytes:   1700,
		IndexCharBytes:  1,
		IndexTextLength: 255,
		NoRestrict:      true,
		SingleCascade:   true,
	}
}

// jsonRows needs compatibility level 130, that of SQL Server 2016. The type is
// close to that of the column, so that an index on it can be used.
func jsonRows(param string, list []any) string {
	typ := "varchar(8000)"
	switch list[0].(type) {
	case int64:
		typ = "bigint"
	case float64:
		typ = "float"
	case string:
		if slices.ContainsFunc(list, func(v any) bool { s, _ := v.(string); return !sqldb.FitsVarchar(s) }) {
			typ = "nvarchar(max)"
		}
	}
	return "OPENJSON(" + param + ") WITH (value " + typ + " '$')"
}

func (dialect) Bind(v any) any { return sqldb.BindISO(v) }

func (dialect) Classify(err error) sqldb.Class {
	var e interface{ SQLErrorNumber() int32 }
	if !errors.As(err, &e) {
		return sqldb.Permanent
	}
	switch e.SQLErrorNumber() {
	case 2601, 2627: // unique index, unique constraint
		return sqldb.Unique
	case 1205, 3960: // deadlock victim, snapshot update conflict
		return sqldb.Conflict
	case 1222: // lock timeout
		return sqldb.Busy
	case 208: // invalid object name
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
		return "float"
	case db.KindBool:
		return "smallint"
	case db.KindTime:
		return "datetime2(3)"
	case db.KindString:
		switch {
		case c.IndexLength > 0:
			return sqldb.Varchar(c.IndexLength)
		case c.Unique, c.Sortable:
			return "varchar(255)"
		case c.Target != "": // both sides of a foreign key need the same length
			return c.Target
		case c.Ref != nil:
			return "varchar(36)"
		}
	}
	return "varchar(8000)"
}

func (dialect) PrimaryKey(ids db.IDs) string {
	if ids.Serial() {
		return "integer identity not null primary key"
	}
	return "varchar(36) not null primary key"
}

func (dialect) Accepts(k db.Kind, reported string) bool {
	var types []string
	switch k {
	case db.KindString:
		types = []string{"varchar", "nvarchar", "uniqueidentifier"}
	case db.KindInt, db.KindFloat:
		types = []string{"int", "bigint", "smallint", "decimal", "float", "double"}
	case db.KindBool:
		types = []string{"bit", "smallint"}
	case db.KindTime:
		types = []string{"datetime2", "date", "datetime"}
	default:
		types = []string{"varchar", "nvarchar", "json"}
	}
	return slices.Contains(types, reported)
}

func (dialect) DefaultSchema(ctx context.Context, c sqldb.Conn) (string, error) {
	return sqldb.ReadString(ctx, c, "SELECT COALESCE(SCHEMA_NAME(), 'dbo')")
}

func (d dialect) SearchPath(ctx context.Context, c sqldb.Conn) ([]string, error) {
	s, err := d.DefaultSchema(ctx, c)
	return []string{s, "dbo"}, err
}

const tablesQuery = `
SELECT o.name, CASE o.type WHEN 'V' THEN 1 ELSE 0 END, c.name, t.name, c.is_nullable,
	CASE WHEN c.default_object_id > 0 OR c.generated_always_type > 0 OR c.is_identity = 1
		OR c.is_computed = 1 OR c.is_rowguidcol = 1 THEN 1 ELSE 0 END,
	c.max_length
FROM sys.objects AS o
INNER JOIN sys.schemas AS s ON s.schema_id = o.schema_id
INNER JOIN sys.columns AS c ON c.object_id = o.object_id
INNER JOIN sys.types AS t ON t.user_type_id = c.user_type_id
WHERE o.type IN ('U', 'V') AND s.name = @p1
ORDER BY o.name, c.column_id`

func (dialect) Tables(ctx context.Context, c sqldb.Conn, schemas []string) ([]sqldb.TableInfo, error) {
	return sqldb.EachSchema(schemas, func(s string) ([]sqldb.TableInfo, error) {
		return sqldb.ReadTables(ctx, c, s, tablesQuery, s)
	})
}

const indexesQuery = `
SELECT t.name, i.name, c.name, i.is_unique,
	CASE WHEN i.is_disabled = 1 OR i.is_hypothetical = 1 OR i.has_filter = 1 THEN 0 ELSE 1 END
FROM sys.indexes AS i
INNER JOIN sys.tables AS t ON t.object_id = i.object_id
INNER JOIN sys.schemas AS s ON s.schema_id = t.schema_id
INNER JOIN sys.index_columns AS k ON k.object_id = i.object_id AND k.index_id = i.index_id
INNER JOIN sys.columns AS c ON c.object_id = k.object_id AND c.column_id = k.column_id
WHERE s.name = @p1 AND i.name IS NOT NULL AND k.key_ordinal > 0
ORDER BY t.name, i.name, k.key_ordinal`

func (dialect) Indexes(ctx context.Context, c sqldb.Conn, schemas []string) ([]sqldb.IndexInfo, error) {
	return sqldb.EachSchema(schemas, func(s string) ([]sqldb.IndexInfo, error) {
		return sqldb.ReadIndexes(ctx, c, s, indexesQuery, s)
	})
}

func (dialect) Lock(ctx context.Context, c sqldb.Conn) (func(context.Context) error, error) {
	_, err := c.Exec(ctx, `DECLARE @r int
EXEC @r = sp_getapplock @Resource = 'better-auth-migrate', @LockMode = 'Exclusive', @LockTimeout = 30000
IF @r < 0 THROW 50000, 'another migration is running', 1`, nil)
	return func(context.Context) error { return nil }, err
}
