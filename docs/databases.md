# Databases

An adapter connects the server to a database. Each one takes a connection pool
or client that the application creates and closes. The snippets here are
shortened; every package has a complete, compiled one in its `example_test.go`.

| Database | Package | Client | Migrations |
|---|---|---|---|
| PostgreSQL | `adapters/postgres` | pgx pool, or `database/sql` | yes |
| MySQL 8 | `adapters/mysql` | `database/sql` | yes |
| SQLite 3.35 | `adapters/sqlite` | `database/sql` | yes |
| SQL Server | `adapters/mssql` | `database/sql` | yes |
| MongoDB | `adapters/mongodb` | mongo-driver v2 | indexes only |
| memory | `adapters/memory` | | not needed |

Tables, columns and stored values are those of the TypeScript server, so both
can work on the same database. Names can be changed and columns added, see
[configuration.md](configuration.md#tables-and-columns).

## Migrations

`betterauth.New` never changes the database. `auth.PlanMigration` compares it
with the configuration, including the tables of plugins, and returns a
`*db.Migration`:

- `Statements` are the commands that bring it up to date. Empty means there is
  nothing to do.
- `Unsafe` lists changes that existing rows would not survive, such as a
  required column without a default. `Apply` then changes nothing and returns
  `db.ErrUnsafeMigration`.
- `Problems` lists differences that no statement repairs.
- `Apply(ctx)` runs the statements. On PostgreSQL, SQLite and SQL Server that
  happens in one transaction. Several processes may do it at the same time.

### The command line

Package `cli` turns the configuration into a command that plans and applies
migrations. Give it the same server as your application, for example in
`cmd/auth/main.go`:

```go
func main() {
	auth, err := app.NewAuth(context.Background())
	if err != nil {
		log.Fatal(err)
	}
	cli.Main(auth)
}
```

```
go run ./cmd/auth migrate              # show the statements, ask, run them
go run ./cmd/auth migrate --yes        # without a question, for deployments
go run ./cmd/auth generate > auth.sql  # write them instead of running them
go run ./cmd/auth generate --empty     # what an empty database needs, without a connection
go run ./cmd/auth check                # does the database fit the configuration?
go run ./cmd/auth create-admin         # the first administrator, needs the admin plugin
go run ./cmd/auth info                 # versions and configuration for a bug report
go run ./cmd/auth secret               # a new BETTER_AUTH_SECRET
```

`cli.Run(ctx, auth, args)` does the same for a subcommand of an existing program
and returns the exit status. `cli.App` opens the server only for commands that
need it and can add flags.

Results go to standard output, questions and messages to standard error. The
exit status is 0 on success, 1 for a failure, 2 for wrong usage and 130 if the
user declines. Without a terminal, or with the variable `CI` set, nothing is
asked: a missing `--yes` is wrong usage. For `check`, 1 means that the database
does not fit and 2 that it could not be checked.

`migrate` refuses unsafe changes and runs nothing. `generate` still writes them,
under a warning, so that you can edit the script.

If the server renames no tables and uses plugins with their default options, the
ready-made program is enough:

```
go install github.com/niklas-schmidt-dev/better-auth-go/cmd/better-auth@beta
export DATABASE_URL=postgres://user:password@localhost:5432/app
better-auth migrate --plugins admin,organization
better-auth generate --dialect mysql --plugins passkey --ids uuid
```

It understands URLs for PostgreSQL, MySQL, SQL Server and MongoDB, files such as
`sqlite:auth.db`, and the connection strings of the Go drivers. It knows nothing
of additional columns or options such as teams of the organization plugin; for
those use package `cli`.

### Rows whose meaning has changed

A migration does not change values. In 1.8 an empty list in the column
`allowedScopes` of `oauthResource` allows all scopes, and in 1.7 it refused all.
Before the first server with 1.8 starts, look for such rows as
[beta-upgrade.md](beta-upgrade.md#resources-with-an-empty-list-of-scopes)
describes.

### Where to run it

**In the deployment.** Run `migrate --yes` once before the new version starts,
with a database user that may change the schema. The user of the server itself
then needs no such right. If you manage the schema with another tool, put the
output of `generate` into a migration of that tool.

**At startup.** For a single small service it is enough to plan and apply right
after `New`, see `Example_migration` in `adapters/postgres/example_test.go`. An
unsafe change then keeps the service from starting.

Before the first request the server compares the tables with the configuration.
If a table or column is missing, all requests fail with an error in the log that
names it. `Advanced.DisableSchemaCheck` turns that off.

### Indexes for big tables

Every sign-in with an external account looks for the row of `account` by its
`accountId`. On PostgreSQL, SQLite and MongoDB the migration creates an index for
that, also in a database that the TypeScript version has created. The server
works without it as well, only slower: with 300,000 accounts a lookup in
PostgreSQL takes 29 ms instead of 0.1 ms. The same goes for the subscriptions and
customer ids of the Stripe plugin.

MySQL and SQL Server only index text of a limited length, and the column has none.
For a new database an option limits it to 255 characters:

```go
Account: betterauth.AccountConfig{Table: db.TableOptions{
	Indexes: []db.Index{{Columns: []string{"accountId"}}},
}},
```

In an existing one, change the type of the column to `varchar(255)` first.

### Expired sessions

The row of a session goes away when the user signs out, or when the browser comes
back after the session has expired. The rows of all others stay. Call
`Sessions.DeleteExpired` from time to time, for example once a day:

```go
n, err := auth.Sessions.DeleteExpired(ctx, time.Now().AddDate(0, 0, -30))
```

It removes the sessions that have expired more than 30 days ago.

## PostgreSQL

```go
pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
if err != nil {
	return err
}
defer pool.Close()
auth, err := betterauth.New(ctx, betterauth.Config{Database: postgres.New(pool, postgres.Options{})})
```

- Share the pool with the rest of the application.
- Tables are found through the `search_path`. The option `Schema: "auth"` puts
  them into a schema of their own, which the migration creates.
- `postgres.NewSQL(db, postgres.Options{})` takes a `*sql.DB`, for example from
  lib/pq.
- PgBouncer works in transaction mode, with the statement cache of pgx. Versions
  before 1.21 need `default_query_exec_mode=exec` in the connection string, and so
  do other poolers without support for prepared statements. Set `Schema` there:
  the `search_path` of a connection does not last. The mode `describe_exec` does
  not work behind a pooler.
- `DisableTransactions` is for proxies without transactions.

## MySQL

```go
database, err := sql.Open("mysql", "user:password@tcp(localhost:3306)/app?parseTime=true&interpolateParams=true")
auth, err := betterauth.New(ctx, betterauth.Config{Database: mysql.New(database, mysql.Options{})})
```

- Statements that run repeatedly are prepared once per connection, up to 128 of
  them. `PreparedStatements` changes the number. `-1` turns it off, for proxies
  that keep a connection to themselves because of prepared statements, such as
  RDS Proxy; `interpolateParams=true` then still needs one round trip per query.
- Keep the time zone of the connection (`loc`) at UTC. If a TypeScript server
  with another time zone shares the database, set `loc` to that zone.
- MySQL commits after every statement that changes the schema. If a migration
  fails halfway, solve the cause and run it again.
- The TypeScript version limits columns that refer to the id of an OAuth client to
  36 characters. In a database it created, widen `clientId` in the tables
  `oauthAccessToken`, `oauthRefreshToken`, `oauthConsent`,
  `oauthClientResource` and `cibaRequest` to `varchar(255)` before you accept
  clients that are identified by a URL.

## SQLite

```go
database, err := sql.Open("sqlite", "file:auth.db?_pragma=journal_mode(wal)&_pragma=foreign_keys(1)")
auth, err := betterauth.New(ctx, betterauth.Config{Database: sqlite.New(database, sqlite.Options{})})
```

- Any `database/sql` driver works. The parameters above are those of
  `modernc.org/sqlite`.
- Keep `foreign_keys(1)`, or `_foreign_keys=on` for `mattn/go-sqlite3`. Foreign
  keys are enforced without it as well, but a write then takes about two thirds
  longer, because SQLite compiles its statements again after every change of the
  setting.
- An in-memory database lives on one connection, so the adapter limits the pool
  to one.

## SQL Server

```go
database, err := sql.Open("sqlserver", "sqlserver://user:password@localhost:1433?database=app")
auth, err := betterauth.New(ctx, betterauth.Config{Database: mssql.New(database, mssql.Options{})})
```

- Text columns are `varchar`. Create the database with a UTF-8 collation, such
  as `Latin1_General_100_CI_AS_SC_UTF8`, or names lose characters.
- `ALTER DATABASE app SET READ_COMMITTED_SNAPSHOT ON` keeps readers from waiting
  for writers.
- A unique constraint allows only one row with NULL. For optional unique columns
  the migration creates a filtered index instead.
- A statement takes at most 2,100 parameters. Longer lists of ids are sent as JSON,
  which needs compatibility level 130 (SQL Server 2016) or higher.

## MongoDB

```go
client, err := mongo.Connect(options.Client().ApplyURI(uri))
if err != nil {
	return err
}
defer client.Disconnect(ctx)
auth, err := betterauth.New(ctx, betterauth.Config{Database: mongodb.New(client.Database("app"), mongodb.Options{})})
if err != nil {
	return err
}
defer auth.Close(ctx) // before the client disconnects
```

- Ids are ObjectIds, or UUIDs with `Advanced.IDs: db.UUIDs`. `db.SerialIDs` is
  not supported.
- Transactions are used if the deployment is a replica set or a sharded cluster.
  A standalone server has none: when an operation fails halfway, the completed
  steps stay. The option `DisableTransactions` forces that behavior.
- Collections need no migration, but unique values depend on indexes. The first
  statement creates missing ones. On a collection that holds documents this
  happens in the background, and a failure, for example because of existing
  duplicates, is only logged. Run the migration in the deployment to find out
  earlier.
- While the primary changes or a server restarts, reads are repeated for up to
  five seconds. A write is repeated if it was not sent, and otherwise once, by the
  client, unless `retryWrites` is off.
- There are no foreign keys. The server deletes the sessions and accounts of a
  user itself; plugins of your own have to do the same.

## Redis

Redis is not a database adapter but the secondary storage:

```go
client := goredis.NewClient(&goredis.Options{Addr: "localhost:6379"})
auth, err := betterauth.New(ctx, betterauth.Config{
	Database:         postgres.New(pool, postgres.Options{}),
	SecondaryStorage: redis.New(client, redis.Options{}),
})
```

- Sessions, verification values and rate limit counters then live in Redis
  only. Set `Session.StoreInDatabase` and `Verification.StoreInDatabase` to keep
  them in the database as well.
- Rate limits hold across all instances of the server. Without Redis each
  instance counts for itself, unless `RateLimit.Storage` is
  `betterauth.RateLimitDatabase`.
- Keys start with `better-auth:`. Applications that share a server need
  different prefixes: `redis.Options{Prefix: "shop:auth:"}`.
- Clusters, rings and Sentinel work, since every operation touches one key.
- Do not let Redis evict keys (`maxmemory-policy noeviction`), or users are
  signed out at random.
- `Clear` deletes all keys with the prefix and `Keys` lists them.

Other stores need the five methods of `db.KV`. `db.NewMemoryKV()` is one for
tests and single instances, and `dbtest.TestKV` checks an implementation.
