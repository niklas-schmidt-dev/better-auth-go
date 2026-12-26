# Go backend with a TanStack Start frontend

`server/` is a Go server with the auth endpoints and one endpoint of its own,
`/api/greeting`, that needs a session. It stores users in PostgreSQL and signs
them in with a password or GitHub. `web/` is a TanStack Start application that
uses the official `better-auth` React client.

## Run it

```sh
# in the root of the repository
export DATABASE_URL='postgres://user:password@localhost:5432/app'
export BETTER_AUTH_URL=http://localhost:3000   # where the browser finds the application
export BETTER_AUTH_SECRET="$(openssl rand -base64 32)"
go run ./examples/tanstack-start/server

# in another terminal
cd examples/tanstack-start/web
pnpm install
pnpm dev                                       # http://localhost:3000
```

The server creates its tables at startup. For GitHub set `GITHUB_CLIENT_ID` and
`GITHUB_CLIENT_SECRET`, and register the callback URL
`http://localhost:3000/api/auth/callback/github`.

`pnpm check` checks the types. `pnpm build && pnpm start` runs the production
build. Other addresses are set with `ADDR` for the Go server, and `PORT` and
`BACKEND_URL` for the frontend.

## One origin (recommended)

The browser only talks to the frontend. [web/src/routes/api/$.ts](web/src/routes/api/$.ts)
forwards everything below `/api` to the Go server. Cookies belong to the
frontend's host, and neither CORS nor any cookie setting is needed.

- `BETTER_AUTH_URL` is the public address of the frontend, since links in mails
  and the callback of GitHub go through it.
- `BACKEND_URL` may be a private address. The Go server need not be public.
- A reverse proxy that sends `/api` to the Go server and the rest to the
  frontend replaces the route.
- The route adds the address of the browser to `X-Forwarded-For`, which rate
  limits count. The Go server believes it if the frontend connects from a
  loopback or private address. If it connects over the internet, or a load
  balancer is in front of the frontend, set `TRUSTED_PROXIES` of the Go server
  to the addresses of both, for example `10.0.0.0/8,203.0.113.7`.

## Two origins

The browser calls the Go server directly, for example `https://api.example.com`
from `https://app.example.com`.

| Variable | For | Example |
|---|---|---|
| `BETTER_AUTH_URL` | Go server | `https://api.example.com` |
| `WEB_ORIGIN` | Go server | `https://app.example.com` |
| `COOKIE_DOMAIN` | Go server | `example.com` |
| `VITE_AUTH_URL` | build of the frontend | `https://api.example.com` |
| `BACKEND_URL` | frontend | `https://api.example.com` |

- `WEB_ORIGIN` becomes a trusted origin. `auth.CORS` answers the preflight
  requests of trusted origins and allows cookies.
- `COOKIE_DOMAIN` shares the session cookie with all subdomains. Without it the
  browser sends the cookie to `api.example.com` only, and the server functions
  of the frontend see nobody signed in. Every subdomain can then read the
  session, so all of them must be trustworthy.
- Both hosts need the same registrable domain. Browsers block the cookies of
  unrelated domains as third-party cookies.
- The callback URL of GitHub is `https://api.example.com/api/auth/callback/github`.

To try it locally, where cookies are shared between ports and `COOKIE_DOMAIN` is
not needed:

```sh
BETTER_AUTH_URL=http://localhost:8080 WEB_ORIGIN=http://localhost:3000 go run ./examples/tanstack-start/server
VITE_AUTH_URL=http://localhost:8080 pnpm dev
```

## Reading the session on the server

Server functions run in the frontend's server, which has no session of its own.
[web/src/lib/session.ts](web/src/lib/session.ts) passes the headers of the
browser's request on, above all `Cookie`, and asks the Go server. It also returns
`Set-Cookie` to the browser, because the Go server extends sessions that are in
use.

`getSession` protects the page `/account` in `beforeLoad`. That decides what the
page shows, not who may read data: the Go server checks the session of every
request to `/api/greeting` itself, with `auth.RequireSession`.
