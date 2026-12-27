# Design

better-auth-go is a Go implementation of the Better Auth server. It is wire
and storage compatible with the TypeScript original, and it is not a
transliteration of it. Two rules decide every question:

1. **Observable behavior follows upstream.** Routes, methods, status codes,
   JSON bodies, error codes and messages, cookies, redirects, table and column
   names, stored value formats and cryptographic formats match the pinned
   version. The official JavaScript client must not notice the difference, and
   a TypeScript server and a Go server can share one database.
2. **Everything else is Go.** Internal structure, public API and option names
   are what an experienced Go developer would design if TypeScript did not
   exist.

## What "Go" means here

- **Types, not maps.** Requests, responses, models and options are structs.
  `map[string]any` appears only where data is open-ended: additional columns,
  raw provider profiles, user metadata.
- **Generics where they remove assertions**: `conn.First[Session](ctx, ...)`,
  `Endpoint[In, Out]`, `Hooks[User]`, `opt.Value[T]`. Not for decoration.
- **`context.Context` first**, honored for cancellation down to the database
  and outgoing HTTP. Transactions travel in the context.
- **Errors are values.** `errors.Is(err, betterauth.ErrInvalidPassword)`,
  `errors.AsType[*betterauth.Error](err)`, wrapping with `%w`. No panics for
  control flow. `Must*` only for package-level setup.
- **Small interfaces, optional capabilities** via type assertion, as in
  `net/http` and `database/sql`. A type that has the method but not the capability
  returns `errors.ErrUnsupported`.
- **Useful zero values.** A flag that is on by default upstream becomes its
  negation (`autoSignIn: true` is `DisableAutoSignIn bool`). A setting whose
  default depends on others is a `Switch` (`Auto`, `On`, `Off`). Durations are
  `time.Duration`, and a negative duration or limit means off or unlimited. Never
  `*bool`.
- **One form for each thing.** Callbacks are `func(ctx, value) (result, error)` and
  find the request in the context. Path lists have one syntax (`Paths`). Stored
  secrets are a `secret.Storage`. All plugins have the same shape.
- **Standard library first**: `net/http`, `encoding/json/v2`, `log/slog`,
  `crypto/*`, `uuid`, `iter`, `sync`, `testing/synctest`. Dependencies need a
  reason: pgx, x/crypto, go-jose, go-webauthn, an XML signature library.
- **Concurrency is a feature.** `*Auth` is immutable after `New` and safe for
  concurrent use. Per-request state lives in `*Request`. Background work is
  tracked and drained by `auth.Close(ctx)`. Remote key sets are cached and
  fetched once under contention. Independent lookups run in parallel when that
  helps latency. Password hashing is bounded by a semaphore, since every hash
  takes 32 MB.
- **No hidden globals**, no `init` side effects, no reflection per request:
  struct plans are compiled once. No `text/template` in library packages, since it
  makes the linker keep every method; a test guards that.
- **Hot path matters**: resolving a session is one indexed query (a join), or
  none with the cookie cache. Benchmarks guard it.
- Names are Go names (`BaseURL`, `UserID`), JSON and column names stay
  upstream's. Package names do not stutter (`organization.Config`).
- Comments state contracts and reasons, never narrate code, and never mention
  TypeScript mechanics ("ported from X").

## Packages

| Package | Contents |
|---|---|
| `betterauth` (root) | `Auth`, `Config`, models, endpoints, sessions, hooks, plugin registry, errors |
| `db` | schema metadata, model mapping, `Conn`, transactions, the `Driver` interface |
| `db/dbtest` | driver conformance suite |
| `adapters/{postgres,mysql,sqlite,mssql,mongodb,memory}` | drivers |
| `adapters/internal/sqldb` | SQL generation, dialects, migrations |
| `oauth` | OAuth/OIDC client, JWKS cache, DPoP, provider interface |
| `social` | built-in providers |
| `jose` | JWT/JWE/JWK helpers with Better Auth's formats |
| `secret` | password hashing, encryption envelopes, forms of storage for secrets, key derivation, random strings |
| `cookie` | JavaScript-compatible cookie parsing, serialization, signing, chunking |
| `bind` | input decoding and validation from struct tags |
| `opt` | optional values |
| `netx` | base URL, host, origin and IP rules, connections to public hosts only |
| `internal/jsonx` | JSON encoding options shared by all responses |
| `plugins/<name>` | one package per plugin |
| `betterauthtest` | test instance, client, fake OAuth provider |
| `cli` | migrations, schema check and first administrator as a command line for applications |
| `cmd/better-auth` | the same without an application, for default options |

Lower packages never import the root package.

## Storage (`db`)

`db/schema.go` and `db/driver.go` are the contract with drivers. On top:

```go
// A model is a struct whose TableKey method names its schema key.
type Session struct {
	ID        string    `db:"id" json:"id"`
	Token     string    `db:"token,unique" json:"token"`
	UserID    string    `db:"userId,index,ref=user.id" json:"userId"`
	ExpiresAt time.Time `db:"expiresAt" json:"expiresAt"`
	IPAddress *string   `db:"ipAddress" json:"ipAddress"`
	Extra     db.Values `db:",extra" json:",embed"` // columns without a field
}
func (Session) TableKey() string { return "session" }
```

Tags: `unique`, `index`, `sortable`, `bigint`, `hidden`, `readonly`,
`optional`, `json`, `ref=table.column`, `ondelete=...`, `default=now|false|0|...`,
`onupdate=now`. A pointer field is a nullable column. `db.TableOf[T]()`
returns the `*Table`; dynamic parts (functions, indexes) are set on the result.

```go
type Model interface{ TableKey() string }

func NewConn(driver Driver, schema Schema, opts ConnOptions) (*Conn, error) // compiles and validates mappings

func (c *Conn) First[T Model](ctx, opts ...Query) (*T, error)     // ErrNotFound
func (c *Conn) Find[T Model](ctx, opts ...Query) ([]T, error)     // default limit 100, db.NoLimit()
func (c *Conn) All[T Model](ctx, opts ...Query) iter.Seq2[*T, error]
func (c *Conn) Count[T Model](ctx, where ...Query) (int, error)
func (c *Conn) FirstJoin[A, B Model](ctx, on db.On, opts ...Query) (*A, *B, error)
func (c *Conn) FindJoin[A, B Model](ctx, on db.On, opts ...Query) ([]A, []B, error)
func (c *Conn) Insert[T Model](ctx, v *T) error                   // fills id, defaults, generated values
func (c *Conn) InsertWithID[T Model](ctx, v *T) error             // keeps v's id
func (c *Conn) Update[T Model](ctx, set db.Patch, where ...Query) (*T, error)     // one row, returns it, ErrNotFound
func (c *Conn) UpdateAll[T Model](ctx, set db.Patch, where ...Query) (int, error)
func (c *Conn) Delete[T Model](ctx, where ...Query) (int, error)
func (c *Conn) Take[T Model](ctx, where ...Query) (*T, error)     // atomic delete-and-return, single winner

db.Eq("userId", id) db.Ne db.Lt db.Lte db.Gt db.Gte db.In db.NotIn
db.Contains db.HasPrefix db.HasSuffix db.Fold(q) db.And(...) db.Or(...)
db.OrderBy("createdAt") db.OrderByDesc("createdAt") db.Limit(n) db.Offset(n)

type Patch map[string]any            // logical names; db.Add(1) is a relative value

func (c *Conn) InTx(ctx, fn func(ctx context.Context) error) error  // nested calls join
func AfterCommit(ctx, fn func(ctx context.Context) error)           // runs now outside a transaction
```

The transaction is carried by the `ctx` handed to `fn`; every Conn call with
that context joins it. Shadow the outer `ctx` so it cannot be used by accident.
Unknown columns are errors that name the table and column. Uniqueness
violations are `db.ErrUnique` (via `errors.Is`) on every driver.

Default query semantics: an empty WHERE on Update/Delete is an error.

## Endpoints (root)

```go
api.SignInEmail = NewEndpoint(Spec{
	Name:    "signInEmail", // operation name, equal to upstream's auth.api key
	Methods: []string{http.MethodPost},
	Path:    "/sign-in/email", // "" makes it callable from Go only
}, a.signInEmail)

func (a *Auth) signInEmail(ctx context.Context, r *Request, in *SignInEmailInput) (SignInEmailResult, error)
```

- `API` is one flat struct, so that go doc lists all operations with their input
  and output. Plugins have an `API` of their own.
- `In` is decoded by `bind` from JSON or form body (`json` tag), query
  (`query` tag) and path (`path` tag). `Out` is any JSON-encodable type, and a
  pointer only if `null` is a possible answer.
- Endpoints that redirect return `Redirect(url)` as error.
- `endpoint.Call(ctx, in, opts...)` runs the same pipeline from Go, typed.
  Options: `WithRequest(*http.Request)`, `WithHeader(http.Header)`,
  `WithResponseWriter(w)` (forwards cookies), `WithResponseHeader(&h)`.
- A hook may replace the result with a value of another type. HTTP clients get
  that as JSON. In Go it is the error of the call if the value is an error, such as
  `*twofactor.Required`, else a `*ReplacedError`. A call never succeeds with an
  empty result.
- Pipeline order over HTTP: base URL and trusted origins, disabled paths, schema
  check, rate limit, middleware added with `Registry.Wrap`, routing, reading the
  body, origin and CSRF checks, `Registry.Middleware`, before hooks (which see and
  may change the undecoded body), decoding, endpoint middleware, handler, after
  hooks. Calls from Go begin with the before hooks.
- Order of after hooks: configuration, `Registry.Gate`, plugins, `Registry.AfterAll`.
  A gate decides whether a sign-in is complete, so that no other hook reacts to a
  session that is taken back. It does not depend on the order of the plugins.
- `*Request` holds per-request state: headers, cookies, resolved base URL,
  current session, new session, response headers, result. It is never shared
  between requests and is available from the context: `RequestFrom(ctx)`. The
  steps of flows with identity providers are apart, in `r.OAuth()`.

## Signing in (root)

`r.SignIn(ctx, user, SignInOptions{...})` is the last step of every way to sign
in. It names the method, and whether a password was all the user needed. Others
react to `r.NewSession()` with that information, instead of comparing paths: the
two-factor plugin takes the session back, the plugin for anonymous users links
accounts, last-login-method remembers the method. Database hooks get it from
`SourceFrom(ctx)`. Where upstream leaves out a path, the plugin leaves out the
method, and `parity/signin_test.go` compares the two.

## Errors (root)

`Error{Status, Code, Message, ...}` encodes as `{"code","message"}`. Base codes
are package variables (`ErrInvalidPassword`), compared by code with
`errors.Is`, and turned into a response with a status:
`return ErrInvalidPassword.WithStatus(http.StatusBadRequest)`. Codes that
upstream declares and this server never returns are registered, for the manifest and
translations, but not exported.

## Plugins (root)

```go
type Plugin interface {
	ID() string
	Register(*Registry) error
}
```

`Registry` collects endpoints, tables, columns for core tables, hooks,
middleware, rate limits, database hooks, error codes and init functions. A plugin
is a struct with `Base`, which holds the server, and a field `API` with its
endpoints. `New(Config)` fills in defaults and builds the endpoints, `Register`
validates and connects. `auth.Plugin[*jwt.Plugin]()` returns the plugin of a
server. Database hooks are typed:
`Hooks[User]{BeforeCreate: func(ctx context.Context, u *User) error}`. See
[writing-plugins.md](writing-plugins.md).

## Input validation (`bind`)

Error text matches upstream's validator, including its path prefix:
`[body.email] Invalid email address`, joined with `; `, code
`VALIDATION_ERROR`, status 400. A value field is required. A pointer field is
optional and rejects null. `opt.Value[T]` accepts absent, null or a value.
A field with `json` and `query` takes the parameter if the body leaves it empty.
Constraints go in the `check` tag: `check:"email"`, `check:"min=1,max=64"`,
`check:"url"`, `check:"oneof=a b"`, `check:"int,positive"`. A type may
implement `Validate() error` for cross-field rules. Unknown members are
dropped, or collected by a `map[string]any` field tagged `json:",embed"`, or
rejected with `check:"strict"` on a `_ struct{}` field.

## Proving parity

Claims are checked by machines, in this order of weight:

1. **Differential conformance** (`conformance/`): the official JavaScript
   client runs the same scenarios against the TypeScript server and the Go
   server with equal configuration. Status, headers, cookies, bodies, captured
   mails and database rows must be equal after normalizing random values.
2. **Interop**: both servers share a database. Sessions, passwords, cookies,
   encrypted tokens and JWTs made by one are accepted by the other.
3. **Manifest** (`upstream/<version>/manifest.json`): extracted from the
   published npm package: every endpoint, method, input schema, error code,
   table, column, index, cookie and rate limit. A Go test compares it with the
   registered Go equivalents.
4. **Ledger** (`parity/ledger/*.json`): every server-side test case in the
   upstream repository is mapped to the Go test that covers its behavior, or
   to a reason why it does not apply. `go run ./tools/parity` verifies that
   the named tests exist and pass, and prints coverage.

Upstream tests are the specification of edge cases. Read them, cover the
behavior in idiomatic Go tests (table-driven where cases share a shape), and
record the mapping. Do not mirror their structure.

A ledger entry is one of:

```json
{"file": "packages/better-auth/src/plugins/two-factor/two-factor.test.ts",
 "title": "should verify otp", "go": "plugins/twofactor:TestOTP/valid_code"}
{"file": "...", "title": "should infer types", "skip": "type-level: TypeScript inference"}
```

Valid skip categories: `type-level`, `client-only`, `runtime-specific`
(Workers, Bun, Prisma, Drizzle), `not-implemented` (counts against coverage).
