# Conformance

Runs the same scenarios with the official JavaScript client against the
TypeScript server and against a candidate, and reports every difference in
status, headers, cookies, bodies, redirects, sent messages, requests to other
services and database rows.

```sh
cd conformance && pnpm install
eval "$(../scripts/testdb.sh env)"        # optional: Postgres and Redis

pnpm self                                 # TypeScript against itself: checks the harness
pnpm conformance                          # against ./goserver
pnpm conformance --coverage               # endpoints of the manifest no scenario reaches
pnpm test && pnpm typecheck               # tests of the comparison itself
node src/cli.ts --help
```

Without `BETTERAUTH_TEST_POSTGRES` (or `--database`) it uses SQLite files.
Without `BETTERAUTH_TEST_REDIS` the `secondary-storage` configuration is
skipped. Node 26 runs the TypeScript directly. `openssl` must be on the path.

### While working on one area

Every run builds the Go server first and takes a few seconds:

```sh
node src/cli.ts --filter core- --brief            # all of scenarios/core-*.ts, one line per failure
node src/cli.ts --filter sessions/                # one configuration, with all differences
node src/cli.ts --filter "sessions/list and"      # one scenario
node src/cli.ts --filter sessions/ --show         # what the scenario does, request by request
node src/cli.ts --filter sessions/ --database sqlite
node src/cli.ts --filter interop.ts               # both servers on one database
node src/cli.ts --filter "two-factor/wrong values" # validation of all inputs of a plugin
```

A filter matches a part of `configuration/scenario`, or the beginning of a
file name in `scenarios/`. It may be repeated. The table at the end counts the
results per configuration. A failure lists the differences, what the Go server
wrote to standard error during the scenario, and a file with both traces in
`out/runs/`. Several runs may be active at the same time.

`CONFORMANCE_RACE=1` builds the Go server with the race detector.

To test another Better Auth version, without changing this directory:

```sh
node ../upstream/with-version.mjs beta . node src/cli.ts --candidate reference
```

`node ../upstream/with-version.mjs --pin 1.7.33 .` changes the pinned version.

## Layout

| Path | Contents |
|---|---|
| `scenarios/` | What happens. Written once, for any server |
| `reference/` | The TypeScript server. `reference/configs/` defines the named configurations |
| `goserver/` | The Go server, a `main` package that follows the contract below. `configs_*.go` are the counterparts of `reference/configs/` |
| `src/compare.ts` | What counts as equal |
| `src/world/` | The internet as the servers see it: OpenID and SAML providers, social networks, Stripe, captcha services |
| `known-differences.json` | Accepted differences, each with a reason |

## The contract for a server under test

One process serves one named configuration. The runner starts one or two of
them per configuration, resets them between scenarios and talks to them on
127.0.0.1.

### Flags

| Flag | Meaning |
|---|---|
| `--list` | Print the names of all supported configurations as a JSON array and exit. Missing ones are reported as unsupported, not as failures |
| `--config` | Name of the configuration |
| `--port` | Port on 127.0.0.1. `0` lets the system choose |
| `--database` | `postgres://...` with a private schema in the `options` parameter (`-csearch_path=...`), or `sqlite:/path/to/file`. Empty for `stateless` |
| `--redis` | `redis://host:port/db#prefix`, or empty. All keys must start with the prefix |
| `--base-url` | The public origin, `http://localhost:3000` for most configurations. It is not the address the process listens on; requests carry it in `Host` and `X-Forwarded-Proto` |
| `--secret` | The auth secret |
| `--egress` | Where outgoing requests go, see below |

The server creates its tables when they are missing and must accept tables
that another server created. Then it prints one line to standard output:

```json
{"ready":true,"port":40123}
```

Everything else it prints is kept and shown when a scenario fails. It exits
on SIGTERM and when standard input reaches its end.

It behaves as in production. The TypeScript server runs with
`NODE_ENV=production`, because upstream relaxes checks otherwise.

### Control endpoints

All other paths belong to the auth handler, including those outside its base
path: `/.well-known/...` has to reach it.

| Endpoint | Meaning |
|---|---|
| `GET /__test/outbox` | JSON array of the messages the configuration sent since the last reset, oldest first |
| `POST /__test/reset` | Empties the outbox, sets the clock back, drops in-memory state and builds the auth instance again, so that it seeds what it seeds at start. The runner has emptied the tables before |
| `POST /__test/clock` `{"offset": ms}` | The server's clock is now the real one plus this offset |
| `POST /__test/call` `{"name", "body", "query", "params", "headers"}` | Calls an operation by its name in `auth.api`, without an HTTP request, and answers with its status, `Set-Cookie` headers and body. `headers` is absent when the caller passes none, which some operations treat as a trusted caller. An operation that does not exist or fails outside its own errors answers `{"testError": "..."}` |

Status 501 on `clock` or `call` means that the server does not have it.
Scenarios that need it are then reported as unsupported.

### Outgoing requests

A request to `https://host/path?query` has to be sent to
`<egress>/https/host/path?query`, with the same method, headers and body.
This is a round tripper around the HTTP client that the configuration uses
for everything. DNS lookups are `GET <egress>/dns/txt/<name>` for TXT records
and `GET <egress>/dns/ip/<name>` for addresses. The answer is a JSON array of
strings, or 404 if the name does not exist. In a scenario, `t.world.dns` holds the
TXT records and `t.world.addresses` the addresses. A host with a handler has a
public address by itself, and `internal.example.com` has a private one.

The requests are part of the comparison, except those a server may cache
(discovery documents and key sets) and headers of the HTTP client itself.

### Configurations

`reference/configs/*.ts` is the definition. Read it next to the scenarios of
the same name. The base in `base.ts` applies to all of them. Callbacks do
nothing but put a message into the outbox, whose `type` and members are part
of the comparison:

| Configuration | Messages |
|---|---|
| any with mails | `verification-email`, `reset-password`: `to`, `url`, `token` |
| `email-verification` | `password-was-reset`, `existing-user-sign-up`, `before-email-verification`, `after-email-verification`, `before-delete`, `after-delete`: `to`; `change-email-confirmation`: `to`, `newEmail`, `url`, `token`; `delete-account`: `to`, `url`, `token` |
| `hooks` | `before`: `path`; `after`: `path`, `newSession`; `user.create.before` and others: see `core.ts` |
| `magic-link*` | `magic-link`: `to`, `url`, `token`, `metadata` |
| `email-otp*` | `otp`: `to`, `otp`, `purpose` |
| `phone-number*` | `phone-otp`, `phone-reset-otp`: `to`, `otp`; `phone-verified`: `phoneNumber` |
| `two-factor*` | `two-factor-otp`: `to`, `otp` |
| `passkey-options`, `passkey-invited` | `passkey-registered`, `passkey-used`: what the hooks were passed |
| `electron-two-factor`, `api-key-factors` | those of the plugins inside |
| `anonymous` | `link-account`: `from`, `to` |
| `organization*` | `invitation`: `id`, `to`, `role`, `organization`, `inviter`; `organization-full` also reports its hooks |
| `device-authorization`, `oauth-device` | `device-request`: `clientId`, `scope` |
| `oauth-par` | `policy`: what `BeforeAuthorization` was passed; `authentication-context`: `requested`, `amr`. `POST /codes/issue` and `/codes/check` call the API without a redirect |
| `oauth-grants` | `before-issue`: `grantType`, `scopes`, `user`, `grant`, `acr`; `token-revoked`: `type`, `reason`, `user`, `grant`, `token`, `seconds`; `reset-password`: `to`, `url`, `token`. Tokens of clients with the name `Refused` are refused |
| `oauth-consent` | `reference`: `organization`, `scopes`, `chosen` |
| `ciba`, `ciba-own-page` | `ciba-request`: `to`, `url` and what the user has to see. Clients called `Agent`, `Nameless` and `Stranger` have an actor, one without a name, and an error |
| `oauth-exchange*` | `exchange`: `client`, `user`, `issuedTo`, `resources`, `scopes`, `actor`, `act`. Clients with the name `Refused` are refused |
| `cimd` | `client-created`: `clientId`, `name`; `client-refreshed`: also `before` |
| `siwe` | `siwe-verify`: the arguments of `verifyMessage`. The signature `valid` is valid |
| `sso*` | `sso-provision`: `email`, `provider`; with `sso-mapping`: `email`, `userInfo` |
| `scim` | `scim-projection`: `user`, `active`, `sources`, `grants` |
| `stripe*` | `stripe-customer`, `stripe-event`, `subscription-*` |
| `stripe-options` | also `stripe-organization-customer`, `trial-*`, and `authorize`: `action`, `own` |

### The Go server

A configuration of a plugin goes into a file of its own,
`goserver/configs_plugins_<name>.go`:

```go
func init() {
	register("magic-link", func(env *Environment) betterauth.Config {
		return withPlugins(env, magiclink.New(magiclink.Config{
			Send: func(_ context.Context, m magiclink.Mail) error {
				env.Send("magic-link", Message{"to": m.Email, "url": m.URL, "token": m.Token})
				return nil
			},
		}))
	})
}
```

`base`, `with` and `withPlugins` in `configs.go` correspond to `base.ts`. The
function runs again at every reset and must create new plugin values.
`env.HTTPClient`, `env.LookupTXT` and `env.LookupIP` lead to the fake internet; the server
already uses the client for requests without one of their own.

The code under test calls `time.Now`. To move its clock, the runner builds with
`go build -overlay` and a copy of the standard library's `time.go` that adds an
offset. A server from a plain `go build` works too, but answers 501 to
`clock`.

## What counts as equal

Both servers get the same requests, but return their own ids, tokens and
times. `src/compare.ts` therefore compares structure:

- A random value matches one of the same length and alphabet. From then on
  the two stand for each other: where one trace repeats a value, the other has
  to repeat its counterpart.
- A time matches a time at the same distance from the start of the run,
  within the duration of the run plus 2.5 seconds. Remaining durations
  (`Max-Age`, `expires_in`, `X-Retry-After`) may differ as much once they have
  counted down. Round ones are configured lifetimes and may differ by two
  seconds.
- JSON, URLs, signed and chunked cookies, JWTs, base64url JSON, HTML and SAML
  messages are opened and compared by content. Encrypted values match by
  their format; that they can be read is what the interop scenarios check.
- Absent and `null` are different. So are encodings of cookie values.
- Not compared: `Date`, `Content-Length`, connection headers, the order of
  JSON members, of table rows and of parallel outgoing requests. A list in
  another order is a remark.

`src/compare.test.ts` changes every member of a trace, one at a time, and
expects each change to be found.

An accepted difference needs an entry in `known-differences.json`; `*`
matches any text:

```json
[{"scenario": "basic/callback URLs", "where": "step 20 *", "reason": "why this is right"}]
```

## Writing a scenario

```ts
scenario("magic-link", "sign up and in", async (t) => {
	const browser = t.browser();                       // cookies, client, raw requests
	t.data(await browser.client.signIn.magicLink({ email: "ada@example.com" }));
	const mail = await t.mail("magic-link");           // waits for the message
	t.status(await browser.open(mail.url), 302);
	t.check(t.data(await browser.client.getSession()), "signed in");
});
```

Everything the browser does is recorded and compared, so a scenario needs no
assertions about details. `t.check`, `t.status`, `t.data` and `t.error` make
sure that it still does what its name says: when one fails on the reference,
the scenario is broken. Prefer `t.advance("8d")` over sleeping and
`t.db.update` over waiting for rare states. Give requests a `label` when they
repeat; labels must not contain random values.

`src/inputs.ts` sends wrong values for every member of every input in the
manifest. `scenarios/core-inputs.ts` and `scenarios/plugins-inputs.ts` register
that per configuration, so validation and its messages need no scenarios of
their own. A new plugin is one line there.

`interop(...)` registers a scenario for two servers with one database:
`t.first` and `t.second`. It runs with the candidate in either role, and the
result has to equal that of the reference alone.
