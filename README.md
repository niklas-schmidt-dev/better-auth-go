# better-auth-go

A Go server for [Better Auth](https://better-auth.com). Your frontend keeps the
official JavaScript client. Your backend is Go, with no Node.js process next to
it.

It follows Better Auth **1.8.0-beta.13** and uses the same routes, JSON, cookies,
database tables and crypto formats. You can point a Go server at the database
of an existing Better Auth installation, and sessions, passwords and passkeys
keep working.

This is an independent project. The Better Auth team does not maintain it.

> The code is new and nobody outside the project has audited it. Read
> [What is checked](#what-is-checked) before you put it in front of real users.

## Quick start

Requires Go 1.27.

```sh
go get github.com/niklas-schmidt-dev/better-auth-go@latest   # follows the stable release of Better Auth
go get github.com/niklas-schmidt-dev/better-auth-go@beta     # follows its beta
```

```go
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/postgres"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	database, err := postgres.Open(os.Getenv("DATABASE_URL"), postgres.Options{})
	if err != nil {
		return err
	}
	defer database.Close()

	auth, err := betterauth.New(ctx, betterauth.Config{
		BaseURL:       "http://localhost:3000",
		Secret:        os.Getenv("BETTER_AUTH_SECRET"),
		Database:      database,
		EmailPassword: betterauth.EmailPasswordConfig{Enabled: true},
		Social: []oauth.Provider{
			social.GitHub(social.Config{
				ClientID:     os.Getenv("GITHUB_CLIENT_ID"),
				ClientSecret: os.Getenv("GITHUB_CLIENT_SECRET"),
			}),
		},
		Plugins: []betterauth.Plugin{
			organization.New(organization.Config{}),
			twofactor.New(twofactor.Config{}),
		},
	})
	if err != nil {
		return err
	}
	defer auth.Close(context.Background()) // waits for mails that are being sent

	mux := http.NewServeMux()
	mux.Handle("/api/auth/", auth)
	mux.Handle("/api/hello", auth.RequireSession(http.HandlerFunc(hello)))

	server := &http.Server{Addr: ":3000", Handler: mux}
	go func() {
		<-ctx.Done()
		_ = server.Shutdown(context.Background())
	}()
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func hello(w http.ResponseWriter, r *http.Request) {
	s, _ := betterauth.SessionFrom(r.Context())
	fmt.Fprintf(w, "Hello %s", s.User.Name)
}
```

The server does not change your database on its own. Create the tables with
`auth.PlanMigration` in your deployment, or from the command line:

```sh
go run github.com/niklas-schmidt-dev/better-auth-go/cmd/better-auth@beta migrate \
  --database "$DATABASE_URL" --plugins organization,two-factor
```

The frontend is unchanged:

```ts
import { createAuthClient } from "better-auth/react";
import { organizationClient, twoFactorClient } from "better-auth/client/plugins";

export const authClient = createAuthClient({
	plugins: [organizationClient(), twoFactorClient()],
});
```

[examples/tanstack-start](examples/tanstack-start) is a complete application
with TanStack Start, Go and PostgreSQL. It covers one origin and two.

## Calling it from Go

`auth.API` holds the endpoints of the core and `API` of a plugin those of the
plugin. Each is a typed function that runs the same hooks as a request.

```go
res, err := auth.API.SignInEmail.Call(ctx, betterauth.SignInEmailInput{
	Email: "ada@example.com", Password: password,
}, betterauth.WithRequest(r), betterauth.WithResponseWriter(w)) // reads and sets cookies
if errors.Is(err, betterauth.ErrInvalidEmailOrPassword) {
	...
}
if second, ok := errors.AsType[*twofactor.Required](err); ok {
	... // ask for a code, see second.Methods
}
```

Your own tables can use the same database layer. Transactions travel in the
context, and mail that you queue in one waits for the commit.

```go
err := auth.DB().InTx(ctx, func(ctx context.Context) error {
	user, err := auth.Users.Get(ctx, id)
	if err != nil {
		return err
	}
	auth.AfterCommit(ctx, "invoice mail", func(ctx context.Context) error { return mail(ctx, user) })
	return auth.DB().Insert(ctx, &Invoice{UserID: user.ID})
})
```

The [examples on pkg.go.dev](https://pkg.go.dev/github.com/niklas-schmidt-dev/better-auth-go#pkg-examples)
show handlers with a session, database hooks and additional columns.

## What is included

**Core.** Email and password, email verification, password reset, 36 social
providers, account linking, sessions with three cookie cache formats, rate
limits, CSRF and origin checks, additional fields, database hooks.

**Plugins.** access, admin, anonymous, api-key, bearer, captcha, ciba, cimd,
custom-session, device-authorization, electron, email-otp, expo, generic-oauth,
haveibeenpwned, i18n, jwt, last-login-method, magic-link, mcp, multi-session,
oauth-popup, oauth-provider (with token exchange), oauth-proxy, one-tap,
one-time-token, open-api, organization, passkey, phone-number, scim, siwe, sso
(OIDC and SAML), stripe, two-factor, username.

**Databases.** PostgreSQL through pgx, MySQL, SQLite, SQL Server, MongoDB and
Redis as secondary storage.

**Left out.** Telemetry: this server sends nothing home.

## What is checked

CI compares this server with the TypeScript one. The tests are in the
repository, so you can run them yourself.

| Check | What it does |
|---|---|
| [conformance](conformance) | The official JavaScript client runs over 500 scenario runs against both servers. Status, headers, cookies, bodies, redirects, mails and database rows have to be equal. In some of them both servers share one database. |
| [parity/REPORT.md](parity/REPORT.md) | Maps each of the 9391 test cases in the Better Auth repository to the Go test that covers it, or to the reason why it does not apply. |
| [upstream/1.8.0-beta.13/manifest.json](upstream/1.8.0-beta.13/manifest.json) | Endpoints, input schemas, tables, error codes, cookies and rate limits, read from the npm package. A Go test compares them with this server. |

[conformance/bench](conformance/bench) compares the speed of both servers and says
how it was measured.

The servers differ on purpose in a few places, for example where upstream
answers 500 to a wrong type and Go answers 400. The full list with reasons is
[conformance/known-differences.json](conformance/known-differences.json).

## Versions

`main` follows the stable releases of Better Auth and the `beta` branch follows
its prereleases. A daily job looks for new versions and opens an issue that
lists what changed. `betterauth.UpstreamVersion` tells you which release a
build is compatible with.

[Releases](https://github.com/niklas-schmidt-dev/better-auth-go/releases) of this
module have their own numbers and are made from `main`. Until 1.0 the Go API can
change between minor versions, and the release notes say what to adjust. The
`beta` branch has no releases, so install it by its branch name each time you
update it. `go get -u` can move you from it to a newer stable release.

## Documentation

- [Configuration](docs/configuration.md): every TypeScript option and its Go name
- [Databases and migrations](docs/databases.md)
- [From 1.7 to 1.8](docs/beta-upgrade.md): what to do before the upgrade, and what behaves differently
- [Writing plugins](docs/writing-plugins.md)
- [Design](docs/design.md): why the code looks the way it does
- [Following Better Auth](docs/upstream-updates.md): how this repository moves to a new upstream version
- [pkg.go.dev](https://pkg.go.dev/github.com/niklas-schmidt-dev/better-auth-go)

## Security

Please report vulnerabilities privately through
[GitHub security advisories](https://github.com/niklas-schmidt-dev/better-auth-go/security/advisories/new).

## License

[MIT](LICENSE), like Better Auth. The behavior, database schema and many texts
come from Better Auth, copyright Bereket Engida.
