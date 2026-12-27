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
	Plugins: []betterauth.Plugin{loginhistory.New(loginhistory.Config{Keep: 20})},
	...
})
```

## The shape of a plugin

All plugins of this repository have the same shape:

```go
type Config struct {
	Keep   int           // entries per user, 50 by default
	MinAge time.Duration // 1 day by default
}

type Plugin struct {
	betterauth.Base // gives access to the server with p.Auth()
	API API         // the endpoints, for calls from Go

	config Config
}

type API struct {
	List   *betterauth.Endpoint[ListInput, ListResult]
	Forget *betterauth.Endpoint[ForgetInput, betterauth.SuccessResult]
}
```

`New(Config)` copies the configuration, fills in defaults and builds the
endpoints:

```go
func New(c Config) *Plugin {
	c.Keep = cmp.Or(c.Keep, 50)
	c.MinAge = cmp.Or(c.MinAge, 24*time.Hour)
	p := &Plugin{config: c}
	p.API.List = betterauth.NewEndpoint(betterauth.Spec{...}, p.list)
	p.API.Forget = betterauth.NewEndpoint(betterauth.Spec{...}, p.forget)
	return p
}
```

`Register` checks the configuration and connects the parts with the server. It
runs once, during `betterauth.New`:

```go
func (p *Plugin) Register(reg *betterauth.Registry) error {
	if p.config.Keep < 0 || p.config.MinAge < 0 {
		return errors.New("Keep and MinAge must not be negative")
	}
	reg.Endpoints(&p.API)
	reg.Tables(db.TableOf[Entry]())
	reg.Errors(ErrTooRecent)
	reg.RateLimit(betterauth.Paths("/login-history/**"), betterauth.RateLimitRule{Window: time.Minute, Max: 30})
	reg.DatabaseHooks(betterauth.DatabaseHooks{
		Session: betterauth.Hooks[betterauth.Session]{AfterCreate: p.record},
		User:    betterauth.Hooks[betterauth.User]{BeforeDelete: p.forgetUser},
	})
	return nil
}
```

- `betterauth.Base` holds the server. It is set before `Register`, and a plugin
  value that already has a server is refused by a second one.
- `reg.Endpoints` takes the struct and registers every endpoint in it. Leave a
  field nil if the configuration turns the endpoint off; a call of it then
  returns an error.
- The database is not open yet. Work that needs it belongs in `reg.OnInit`, and
  what has to be stopped in `reg.OnClose`.
- Zero values of a configuration are the defaults. A flag that turns off what is
  on by default is called `DisableX`, three states are a `betterauth.Switch`, and
  a negative duration or limit means off or unlimited.
- A callback in a configuration is `func(ctx, value) (result, error)`. It finds the
  request with `betterauth.RequestFrom(ctx)`. A question is answered with
  `(bool, error)`, a refusal with a reason is an error, and several values are one
  struct.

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

The value is in `user.Extra["locale"]`. Export a function that reads it, named
after the column: `func Locale(u *betterauth.User) string`.

Queries are typed and use the names of the `db` tags:

```go
entries, err := p.Auth().DB().Find[Entry](ctx, db.Eq("userId", id), db.OrderByDesc("createdAt"), db.Limit(20))
```

- `First`, `Update` and `Take` return `db.ErrNotFound` if nothing matches.
- `Take` deletes a row and returns it. Of concurrent callers only one gets it,
  which is what single-use tokens need.
- To read only some columns, use a second struct with the same `TableKey`, those
  fields and ``_ struct{} `db:",partial"` ``.
- `FirstJoin` loads a pair of rows and `FindJoin` a list of them, leaving out rows
  without a counterpart. Where those count, load the related rows with one more `Find`
  and `db.In`. Conditions belong to the first model. MongoDB looks up the second row of
  every first one that matches them, so do not join to search by the second.
- `InTx` runs a function in a transaction. Use the context it passes to you. Mail
  and other effects outside the database belong in `auth.AfterCommit`.

For users, sessions, accounts and verification values use the services
`Users`, `Sessions`, `Accounts` and `Verifications` of the server. They run the
hooks and know about secondary storage.

A value that whoever reads the database must not learn, such as a mailed code, has
a setting of the type `secret.Storage`: `secret.Plain`, `secret.Hashed`,
`secret.Encrypted` or one with functions of the application. `Seal`, `Open` and
`Matches` do the rest.

## Endpoints

```go
p.API.Forget = betterauth.NewEndpoint(betterauth.Spec{
	Name:    "forgetLoginHistoryEntry",
	Methods: []string{http.MethodPost},
	Path:    "/login-history/forget",
	Use:     []betterauth.Middleware{betterauth.NeedSession},
}, p.forget)
```

The handler gets the decoded input and returns the output or an error:

```go
type ForgetInput struct {
	ID string `json:"id" check:"nonempty" doc:"The id of the entry"`
}

func (p *Plugin) forget(ctx context.Context, r *betterauth.Request, in *ForgetInput) (betterauth.SuccessResult, error)
```

- `json` names a member of the body, `query` a query parameter and `path` a part
  of the path. An optional field may have both `json` and `query`. `check` holds
  the validation rules, listed in the documentation of package `bind`. Invalid
  input is answered with 400 before the handler runs.
- The output is a struct. Make it a pointer only if `null` is a possible answer.
  `StatusResult`, `SuccessResult` and `SignInResult` are there for common ones.
- Behind `NeedSession`, `r.Session()` is never nil. `NeedStoredSession` notices a
  session that was revoked, and `NeedFreshSession` asks for a recent sign-in.
- `r.Owned` loads a row by an id from the input and refuses the row of another
  user. Without that check, users could change each other's data.
- `r.Trusted()` is true for calls from Go without headers, in which the
  application itself asks.
- Start paths with the name of the plugin. An endpoint without a path can only
  be called from Go.
- `betterauth.Redirect(url)` as error redirects. Check targets that come from the
  request with `r.TrustsRedirect` first.

From Go, an endpoint is called with the headers of the user:

```go
res, err := plugin.API.List.Call(ctx, loginhistory.ListInput{Limit: 5}, betterauth.WithRequest(req))
```

The JavaScript client reaches it with
`authClient.$fetch("/login-history/list", { query: { limit: 5 } })`.

## Errors

```go
var ErrTooRecent = betterauth.NewError("LOGIN_HISTORY_ENTRY_TOO_RECENT", "This sign-in is too recent to be removed")

return betterauth.SuccessResult{}, ErrTooRecent.WithStatus(http.StatusBadRequest)
```

The client gets the code and the message. `betterauth.StatusError` is an error
without a code. Any other error is logged and answered with 500 and no details.
Errors are compared by code, so use the variable of the core where one exists
instead of declaring its code again. `reg.Errors` lists the codes of the plugin.

## Signing users in

A plugin with a way to sign in ends with

```go
session, err := r.SignIn(ctx, user, betterauth.SignInOptions{Method: "badge"})
```

`Method` tells hooks and other plugins how the user came. Set `Password` if a
password was all the user needed: the two-factor plugin then asks for a second
factor. New users are stored with `Users.Create` and a `ProvisioningSource` with the
same method.

A plugin that signs users in with an identity provider uses `r.OAuth()`, which has
the steps of such a flow: `Start`, `Load`, `Exchange` and `Complete`.

## Hooks

| Method | Runs |
|---|---|
| `reg.Wrap` | net/http middleware around every request below the base path |
| `reg.Middleware` | for matching HTTP requests, after rate limit and origin check |
| `reg.Before` | before matching endpoints; may change the body, answer or refuse |
| `reg.Gate` | like `reg.After`, but before the after hooks of all plugins; may take the new session back |
| `reg.After` | after matching endpoints, also after errors; may replace the result |
| `reg.AfterAll` | like `reg.After`, but when all other hooks are done; only one per request |
| `reg.DatabaseHooks` | around writes to the core tables |

The hooks of the configuration run before those of plugins, and those of one kind
in the order of the plugins.

What matches is decided by a `Matcher`: `betterauth.Paths("/sign-in/*")`,
`betterauth.PathPrefix`, `betterauth.Always` or a function of the request. An
after hook that reacts to sign-ins looks at the new session instead of the path,
so that it also works for endpoints of other plugins:

```go
reg.After(betterauth.Always, func(ctx context.Context, r *betterauth.Request) error {
	if s := r.NewSession(); s != nil && s.Method != "" {
		...
	}
	return nil
})
```

### Sign-ins that need another step

A plugin that asks for more than one proof registers a gate. It takes the session
back before another plugin reacts to it:

```go
reg.Gate(betterauth.Always, func(ctx context.Context, r *betterauth.Request) error {
	s := r.NewSession()
	if s == nil || !p.needsBadge(s.User) {
		return nil
	}
	if err := r.SuspendSession(); err != nil {
		return err
	}
	if err := p.Auth().Sessions.Delete(ctx, s.Session.Token); err != nil {
		return err
	}
	...
})
```

From then on `r.NewSession()` is nil. A hook that has to tell this from a request
without a sign-in asks `r.PendingUser()`. `reg.AfterAll` is for a plugin that hands
the finished sign-in over to somebody else, such as a desktop app, and therefore has
to know that no hook will change it any more.

### Database hooks

The example uses `DatabaseHooks`, since a session can come from many endpoints.
Before hooks of the database run inside the transaction: an error undoes the
write. After hooks run once it has committed. An error then reaches the client
although the write stays, so optional work should go through `Background`, which
logs errors:

```go
func (p *Plugin) record(ctx context.Context, s *betterauth.Session) error {
	p.Auth().Background(ctx, "record sign-in", func(ctx context.Context) error { ... })
	return nil
}
```

`reg.Wrap` is for work below the endpoints, such as another way to read the origin
of a request:

```go
reg.Wrap(func(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if blocked(req) {
			p.Auth().ServeError(w, req, ErrBlocked.WithStatus(http.StatusForbidden))
			return
		}
		next.ServeHTTP(w, req)
	})
})
```

## Requests to other servers

`p.Auth().HTTPClient()` sends requests to servers that the application has
configured. If somebody else has chosen the URL, such as a user or a registered
client, use `p.Auth().PublicClient()`: it refuses hosts that only this server can
reach, connects to the address that was checked, and follows no redirects.

A signed statement of another server, such as an ID token, is only good for one
sign-in if it contains a value this server has issued. `Auth.IssueNonce` returns
such a value for a scope of the plugin, and `Auth.TakeNonce` accepts it once. Take
it before you check the signature.

## Other parts

- `reg.OnClaim` runs when the owner of an address takes over a user whose address
  was not verified. Whoever registered the user may be somebody else, so a plugin
  that stores credentials, such as keys, removes them there.
- `reg.OnPasswordReset` runs when a user has got a new password without the old
  one. A plugin that has given out other credentials, such as tokens, revokes them
  there.
- `reg.CheckUsers` adds a reason to refuse a user, such as a ban. A plugin that lets
  users act without a session asks `auth.Users.Check`.
- `reg.Providers` adds identity providers, `reg.TrustedOrigins` origins.
- `reg.TableOptions` applies the names and columns the application has chosen for
  a table.
- `auth.Plugin[*loginhistory.Plugin]()` finds the plugin of a server. During
  `Register`, `reg.Plugin` also finds plugins that come later in the configuration.
  A plugin that contains another one, as mcp contains the OAuth provider, returns it
  from a method `Unwrap() betterauth.Plugin`, so both are found.

## Tests

Package `betterauthtest` runs a server with an empty database and a signed-in
browser inside a test:

```go
srv := betterauthtest.New(t, func(c *betterauth.Config) {
	c.Plugins = append(c.Plugins, loginhistory.New(loginhistory.Config{}))
})
browser := srv.SignIn(t)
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
