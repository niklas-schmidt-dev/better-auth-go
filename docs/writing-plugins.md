# Writing plugins

A plugin is a Go value with an id and a `Register` method:

```go
type Plugin interface {
	ID() string
	Register(reg *betterauth.Registry) error
}
```

This guide goes through [examples/plugin/loginhistory](../examples/plugin/loginhistory/loginhistory.go),
a complete plugin that records sign-ins. It adds a table, two endpoints, an
error code, a rate limit and database hooks.

```go
auth, err := betterauth.New(ctx, betterauth.Config{
	Plugins: []betterauth.Plugin{&loginhistory.Plugin{Keep: 20}},
	...
})
```

## The plugin value

Settings are exported fields whose zero value is the default. Endpoints are
exported fields as well, so that applications can call them from Go:

```go
type Plugin struct {
	Keep   int           // entries per user, 50 by default
	MinAge time.Duration // 1 day by default

	List   *betterauth.Endpoint[ListInput, *ListResult]
	Forget *betterauth.Endpoint[ForgetInput, *betterauth.SuccessResult]

	auth *betterauth.Auth
}
```

`Register` runs once, during `New`. It fills in defaults, keeps `reg.Auth()` and
hands everything the plugin adds to the registry. The database is not open yet:
work that needs it belongs in `reg.OnInit`. A plugin value belongs to one server
and must not be registered with a second one.

## Tables

A model is a struct with `db` tags and a method that names its table:

```go
type Entry struct {
	ID        string    `db:"id" json:"id"`
	UserID    string    `db:"userId,index,ref=user.id" json:"userId"`
	IPAddress *string   `db:"ipAddress" json:"ipAddress"`
	UserAgent *string   `db:"userAgent" json:"userAgent"`
	CreatedAt time.Time `db:"createdAt,default=now" json:"createdAt"`
}

func (Entry) TableKey() string { return "loginHistory" }
```

`reg.Tables(db.TableOf[Entry]())` makes it part of the schema, so migrations
create it. A pointer is a nullable column. `ref` declares a foreign key, which
cascades on SQL databases. It is also what makes MongoDB store an id in its
native type, so declare it for every column that holds one.

To add a column to a core table, pass a table with its key and the new column:

```go
reg.Tables(&db.Table{Key: "user", Columns: []*db.Column{{Name: "locale", Kind: db.KindString, Nullable: true}}})
```

The value is in `user.Extra["locale"]`.

Queries are typed and use the names of the `db` tags:

```go
entries, err := p.auth.DB().Find[Entry](ctx, db.Eq("userId", id), db.OrderByDesc("createdAt"), db.Limit(20))
```

- `First`, `Update` and `Take` return `db.ErrNotFound` if nothing matches.
- `Take` deletes a row and returns it. Of concurrent callers only one gets it,
  which is what single-use tokens need.
- To read only some columns, use a second struct with the same `TableKey`, those
  fields and ``_ struct{} `db:",partial"` ``.
- `FirstJoin` loads a pair of rows. For lists, load the related rows with one more
  `Find` and `db.In`.
- `InTx` runs a function in a transaction. Use the context it passes to you. Mail
  and other effects outside the database belong in `db.AfterCommit`.

For users, sessions, accounts and verification values use the services
`auth.Users`, `auth.Sessions`, `auth.Accounts` and `auth.Verifications`. They run
the hooks and know about secondary storage.

## Endpoints

```go
p.Forget = betterauth.NewEndpoint(betterauth.Spec{
	Name:    "forgetLoginHistoryEntry",
	Methods: []string{http.MethodPost},
	Path:    "/login-history/forget",
	Use:     []betterauth.Middleware{betterauth.RequireSession},
}, p.forget)
```

The handler gets the decoded input and returns the output or an error:

```go
type ForgetInput struct {
	ID string `json:"id" check:"nonempty" doc:"The id of the entry"`
}

func (p *Plugin) forget(ctx context.Context, r *betterauth.Request, in *ForgetInput) (*betterauth.SuccessResult, error)
```

- `json` names a member of the body, `query` a query parameter and `path` a part
  of the path. `check` holds the validation rules, listed in the documentation
  of package `bind`. Invalid input is answered with 400 before the handler runs.
- Behind `RequireSession`, `r.Session()` is never nil. `RequireFreshSession` asks
  for a recent sign-in.
- `betterauth.Owned` loads a row by an id from the input and refuses the row of
  another user. Without that check, users could change each other's data.
- Start paths with the name of the plugin. An endpoint without a path can only
  be called from Go.
- `betterauth.Redirect(url)` as error redirects. Check targets that come from the
  request with `r.TrustsRedirect` first.

From Go, an endpoint is called with the headers of the user:

```go
res, err := plugin.List.Call(ctx, loginhistory.ListInput{Limit: 5}, betterauth.WithRequest(req))
```

The JavaScript client reaches it with
`authClient.$fetch("/login-history/list", { query: { limit: 5 } })`.

## Errors

```go
var ErrTooRecent = betterauth.NewError("LOGIN_HISTORY_ENTRY_TOO_RECENT", "This sign-in is too recent to be removed")

return nil, ErrTooRecent.With(http.StatusBadRequest)
```

The client gets the code and the message. Any other error is logged and answered
with 500 and no details. `reg.Errors` lists the codes for the documentation.

## Hooks

| Method | Runs |
|---|---|
| `reg.OnRequest` | for every HTTP request, before routing |
| `reg.Middleware` | for paths that match a pattern, after rate limit and origin check |
| `reg.Before` | before matching endpoints; may change the body, answer or refuse |
| `reg.After` | after matching endpoints, also after errors; may replace the result |
| `reg.OnResponse` | for every HTTP response |
| `reg.DatabaseHooks` | around writes to the core tables |

```go
reg.After(betterauth.Paths("/sign-in/email"), func(ctx context.Context, r *betterauth.Request) error {
	if s := r.NewSession(); s != nil {
		...
	}
	return nil
})
```

The example uses `DatabaseHooks`, since a session can come from many endpoints.
Before hooks of the database run inside the transaction: an error undoes the
write. After hooks run once it has committed. An error then reaches the client
although the write stays, so optional work should go through `auth.Background`,
which logs errors:

```go
func (p *Plugin) record(ctx context.Context, s *betterauth.Session) error {
	p.auth.Background(ctx, "record sign-in", func(ctx context.Context) error { ... })
	return nil
}
```

## Other parts

- `reg.RateLimit(match, window, limit)` limits paths of the plugin.
- `reg.Providers` adds identity providers, `reg.TrustedOrigins` origins.
- `reg.OnClose` stops goroutines of the plugin.
- `betterauth.Lookup[*loginhistory.Plugin](auth)` finds another plugin.

## Tests

Package `betterauthtest` runs a server with an empty database and a signed-in
browser inside a test:

```go
srv := betterauthtest.New(t, func(c *betterauth.Config) {
	c.Plugins = append(c.Plugins, &loginhistory.Plugin{})
})
browser := srv.SignedIn(t)
browser.Get(t, "/login-history/list").Want(t, 200)
srv.Client().Get(t, "/login-history/list").Want(t, 401)
```

It works inside `testing/synctest`, so a test can let a day pass. See
[loginhistory_test.go](../examples/plugin/loginhistory/loginhistory_test.go).

The tests use SQLite in memory. `BETTERAUTH_TEST_DB` runs them on another
database: `memory`, `postgres`, `mysql`, `mssql` or `mongodb`, whose address is
expected in `BETTERAUTH_TEST_POSTGRES` and so on. In this repository
`scripts/testdb.sh` starts the servers and prints the variables:

```sh
scripts/testdb.sh up
eval "$(scripts/testdb.sh env)"
BETTERAUTH_TEST_DB=mongodb go test ./plugins/...
```
