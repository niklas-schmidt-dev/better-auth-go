# Configuration

A server is configured with one struct, `betterauth.Config`. The tables below
list every option of the TypeScript server (`BetterAuthOptions`, version 1.8.0-beta.13)
with the Go field that replaces it. `go doc betterauth.Config` describes the
fields in detail.

Rules that hold for all fields, also those of the plugins:

- The zero value of a field is its default.
- A flag that is on by default in TypeScript has the opposite name in Go, so
  `autoSignIn: false` becomes `DisableAutoSignIn: true`. These are marked
  *inverted*.
- A setting whose default depends on others is a `Switch`: `On`, `Off` or, by
  default, `Auto`.
- A negative duration or limit means off or unlimited. TypeScript uses `0` for
  that, which is the default in Go.
- Durations are `time.Duration`, not seconds.
- Paths are those below the base path. A star stands for a part of a path
  without slashes, `/**` at the end for everything below: `/sign-in/*`,
  `/scim/**`.
- Callbacks have the form `func(ctx, value) (result, error)`. There is no
  `request` argument: `betterauth.RequestFrom(ctx)` returns the current request.
- `New` checks the configuration and returns an error that names the field.

A minimal configuration:

```go
auth, err := betterauth.New(ctx, betterauth.Config{
	BaseURL:       "https://example.com",
	Secret:        os.Getenv("BETTER_AUTH_SECRET"), // the default
	Database:      postgres.New(pool, postgres.Options{}),
	EmailPassword: betterauth.EmailPasswordConfig{Enabled: true},
	Social: []oauth.Provider{
		social.GitHub(social.Config{ClientID: id, ClientSecret: secret}),
	},
})
```

## General

| TypeScript | Go | Default | Note |
|---|---|---|---|
| `appName` | `AppName` | `"Better Auth"` | |
| `baseURL` (string) | `BaseURL` | environment | Reads `BETTER_AUTH_URL`, `NEXT_PUBLIC_BETTER_AUTH_URL`, `PUBLIC_BETTER_AUTH_URL`, `NUXT_PUBLIC_BETTER_AUTH_URL`, `NUXT_PUBLIC_AUTH_URL`, `BASE_URL`. Without any, URLs follow the Host header and a warning is logged. |
| `baseURL.allowedHosts` | `DynamicBaseURL.AllowedHosts` | | |
| `baseURL.protocol` | `DynamicBaseURL.Protocol` | that of the request | `HTTP`, `HTTPS`, or `HTTPOrHTTPS` for `"auto"`. |
| `baseURL.fallback` | `DynamicBaseURL.Fallback` | none | |
| `basePath` | `BasePath` | `"/api/auth"` | |
| `secret` | `Secret` | environment | Reads `BETTER_AUTH_SECRET`, then `AUTH_SECRET`. |
| `secrets` | `Secrets` | environment | `[]secret.Version{{Number: 2, Value: "..."}}`, the current one first. Reads `BETTER_AUTH_SECRETS`. |
| `database` | `Database` | none | An adapter, see [databases.md](databases.md). Without one the server is stateless. |
| `database.casing` | `Advanced.SnakeCase` | off | `"snake"` is `true`. |
| `database.schemaName` | | | `postgres.Options{Schema: name}` |
| `database.transaction` | | on | *Inverted*: `DisableTransactions` in the options of the adapter. TypeScript has it off for SQL databases. |
| `database.debugLogs` | `Trace` | off | Reports every statement. |
| `secondaryStorage` | `SecondaryStorage` | none | `redis.New(client, redis.Options{})` or any `db.KV`. |
| `socialProviders` | `Social` | none | A list of `oauth.Provider`, see package `social`. |
| `plugins` | `Plugins` | none | See [writing-plugins.md](writing-plugins.md). |
| `trustedOrigins` (list) | `TrustedOrigins` | none | `BETTER_AUTH_TRUSTED_ORIGINS` adds to it. Scheme, host and port, with the wildcards of `netx.Origins`. `https://example.com/**` matches `https://example.com` and no longer name. |
| `trustedOrigins` (function) | `TrustedOriginsFunc` | none | Both may be set. The headers are in `Header` of the request, also for calls from Go. |
| `disabledPaths` | `DisabledPaths` | none | |
| `hooks.before` | `Hooks.Before` | none | |
| `hooks.after` | `Hooks.After` | none | |
| `databaseHooks` | `DatabaseHooks` | none | See [Hooks](#hooks). |
| `logger` | `Logger` | `slog.Default()` | A `*slog.Logger`. Its handler decides on level, format and colors. |
| `experimental.instrumentation` | `Trace` | off | A function that can create OpenTelemetry spans. |
| `telemetry` | | | There is no telemetry. |

## Email and password

| TypeScript | Go | Default | Note |
|---|---|---|---|
| `emailAndPassword.enabled` | `EmailPassword.Enabled` | off | |
| `emailAndPassword.disableSignUp` | `EmailPassword.DisableSignUp` | off | |
| `emailAndPassword.requireEmailVerification` | `EmailPassword.RequireEmailVerification` | off | |
| `emailAndPassword.autoSignIn` | `EmailPassword.DisableAutoSignIn` | signs in | *Inverted.* |
| `emailAndPassword.minPasswordLength` | `EmailPassword.MinPasswordLength` | 8 | Negative for none. |
| `emailAndPassword.maxPasswordLength` | `EmailPassword.MaxPasswordLength` | 128 | Negative for none. |
| `emailAndPassword.sendResetPassword` | `EmailPassword.SendResetPassword` | none | |
| `emailAndPassword.resetPasswordTokenExpiresIn` | `EmailPassword.ResetTokenExpiresIn` | 1 hour | |
| `emailAndPassword.onPasswordReset` | `EmailPassword.OnPasswordReset` | none | |
| `emailAndPassword.revokeSessionsOnPasswordReset` | `EmailPassword.RevokeSessionsOnReset` | off | |
| `emailAndPassword.onExistingUserSignUp` | `EmailPassword.OnExistingUserSignUp` | none | |
| `emailAndPassword.customSyntheticUser` | `EmailPassword.SyntheticUser` | none | |
| `emailAndPassword.password.hash`, `.verify` | `EmailPassword.Hasher` | scrypt | One interface with both functions. |

## Email verification

| TypeScript | Go | Default | Note |
|---|---|---|---|
| `emailVerification.sendVerificationEmail` | `EmailVerification.Send` | none | |
| `emailVerification.sendOnSignUp` | `EmailVerification.SendOnSignUp` | follows `EmailPassword.RequireEmailVerification` | `On` or `Off`. |
| `emailVerification.sendOnSignIn` | `EmailVerification.SendOnSignIn` | off | |
| `emailVerification.autoSignInAfterVerification` | `EmailVerification.AutoSignIn` | off | |
| `emailVerification.expiresIn` | `EmailVerification.ExpiresIn` | 1 hour | |
| `emailVerification.beforeEmailVerification` | `EmailVerification.BeforeVerify` | none | |
| `emailVerification.afterEmailVerification` | `EmailVerification.AfterVerify` | none | |

## User

| TypeScript | Go | Default | Note |
|---|---|---|---|
| `user.modelName`, `.fields`, `.additionalFields` | `User.Table` | | See [Tables and columns](#tables-and-columns). |
| `user.validateUserInfo` | `User.Validate` | none | Gets the user and the source in a `Provisioning`. Return a `*betterauth.Rejection` to refuse. |
| `user.changeEmail.enabled` | `User.ChangeEmail.Enabled` | off | |
| `user.changeEmail.sendChangeEmailConfirmation` | `User.ChangeEmail.SendConfirmation` | none | |
| `user.changeEmail.updateEmailWithoutVerification` | `User.ChangeEmail.UpdateWithoutVerification` | off | |
| `user.deleteUser.enabled` | `User.DeleteUser.Enabled` | off | |
| `user.deleteUser.sendDeleteAccountVerification` | `User.DeleteUser.SendVerification` | none | |
| `user.deleteUser.deleteTokenExpiresIn` | `User.DeleteUser.TokenExpiresIn` | 24 hours | |
| `user.deleteUser.beforeDelete` | `User.DeleteUser.BeforeDelete` | none | |
| `user.deleteUser.afterDelete` | `User.DeleteUser.AfterDelete` | none | |

## Session

| TypeScript | Go | Default | Note |
|---|---|---|---|
| `session.modelName`, `.fields`, `.additionalFields` | `Session.Table` | | |
| `session.expiresIn` | `Session.ExpiresIn` | 7 days | |
| `session.updateAge` | `Session.UpdateAge` | 1 day | Negative extends a session on every use. |
| `session.disableSessionRefresh` | `Session.DisableRefresh` | off | |
| `session.deferSessionRefresh` | `Session.DeferRefresh` | off | |
| `session.freshAge` | `Session.FreshAge` | 1 day | Negative turns the check off. |
| `session.storeSessionInDatabase` | `Session.StoreInDatabase` | off | Only with `SecondaryStorage`. |
| `session.preserveSessionInDatabase` | `Session.PreserveInDatabase` | off | |
| `session.cookieCache.enabled` | `Session.CookieCache.Enabled` | off; on if stateless | |
| `session.cookieCache.maxAge` | `Session.CookieCache.ExpiresIn` | 5 minutes; `Session.ExpiresIn` if stateless | |
| `session.cookieCache.strategy` | `Session.CookieCache.Strategy` | `CacheCompact`; `CacheJWE` if stateless | `CacheCompact`, `CacheJWT` or `CacheJWE`. |
| `session.cookieCache.refreshCache` | `Session.CookieCache.Refresh` | on if stateless | `On` or `Off`. Ignored with a database or secondary storage. |
| `session.cookieCache.refreshCache.updateAge` | `Session.CookieCache.RefreshAge` | a fifth of `ExpiresIn` | |
| `session.cookieCache.version` (string) | `Session.CookieCache.Version` | `"1"` | |
| `session.cookieCache.version` (function) | `Session.CookieCache.VersionFunc` | none | |

A server is stateless if neither `Database` nor `SecondaryStorage` is set.

## Account

| TypeScript | Go | Default | Note |
|---|---|---|---|
| `account.modelName`, `.fields`, `.additionalFields` | `Account.Table` | | |
| `account.updateAccountOnSignIn` | `Account.DisableUpdateOnSignIn` | updates | *Inverted.* |
| `account.accountLinking.enabled` | `Account.Linking.Disabled` | links | *Inverted.* |
| `account.accountLinking.disableImplicitLinking` | `Account.Linking.DisableImplicit` | off | |
| `account.accountLinking.requireLocalEmailVerified` | `Account.Linking.AllowUnverifiedLocalEmail` | requires it | *Inverted.* Deprecated in TypeScript. |
| `account.accountLinking.trustedProviders` (list) | `Account.Linking.TrustedProviders` | none | |
| `account.accountLinking.trustedProviders` (function) | `Account.Linking.TrustedProvidersFunc` | none | Both may be set. |
| `account.accountLinking.allowDifferentEmails` | `Account.Linking.AllowDifferentEmails` | off | |
| `account.accountLinking.allowUnlinkingAll` | `Account.Linking.AllowUnlinkingAll` | off | |
| `account.accountLinking.updateUserInfoOnLink` | `Account.Linking.UpdateUserInfo` | off | |
| `account.encryptOAuthTokens` | `Account.EncryptTokens` | off | |
| `account.skipStateCookieCheck` | `Account.DisableStateCookieCheck` | off | |
| `account.storeStateStrategy: "cookie"` | `Account.StoreStateInCookie` | off; on if stateless | |
| `account.storeAccountCookie` | `Account.StoreInCookie` | off; on without a database | |

## Verification

| TypeScript | Go | Default | Note |
|---|---|---|---|
| `verification.modelName`, `.fields`, `.additionalFields` | `Verification.Table` | | |
| `verification.disableCleanup` | `Verification.DisableCleanup` | off | |
| `verification.storeIdentifier` | `Verification.Identifiers` | as is | A map from a prefix to a `secret.Storage`; the key `""` is `storeIdentifier.default`, the others are `storeIdentifier.overrides`. `"hashed"` is `secret.Hashed`, `{hash}` is `secret.HashedBy(f)`. |
| `verification.storeInDatabase` | `Verification.StoreInDatabase` | off | Only with `SecondaryStorage`. |

## Rate limit

| TypeScript | Go | Default | Note |
|---|---|---|---|
| `rateLimit.enabled` | `RateLimit.Enabled` | on | `On` or `Off`. TypeScript only limits if `NODE_ENV` is `production`; Go limits unless `Advanced.Development` is set. |
| `rateLimit.window` | `RateLimit.Window` | 10 seconds | |
| `rateLimit.max` | `RateLimit.Max` | 100 | Negative for no limit. |
| `rateLimit.customRules` | `RateLimit.Rules` | none | `false` is `RateLimitRule{Max: -1}`, a function is `RateLimitRule{Func: f}`. |
| `rateLimit.storage` | `RateLimit.Storage` | `SecondaryStorage`, else memory | `RateLimitMemory`, `RateLimitDatabase` or `RateLimitSecondary`. |
| `rateLimit.customStorage` | `RateLimit.Limiter` | none | |
| `rateLimit.modelName`, `.fields` | `RateLimit.Table` | | |

## Errors

| TypeScript | Go | Default | Note |
|---|---|---|---|
| `onAPIError.throw` | `OnError.Propagate` | off | `ServeHTTP` panics with the error. |
| `onAPIError.onError` | `OnError.Handle` | logs | |
| `onAPIError.errorURL` | `OnError.URL` | built-in page | |
| `onAPIError.customizeDefaultErrorPage` | `OnError.Page` | | `Style` is CSS for the page instead of one option per color and size. A page without a style is the default one, also in production. |

## Advanced

| TypeScript | Go | Default | Note |
|---|---|---|---|
| `advanced.ipAddress.ipAddressHeaders` | `Advanced.ClientIP.Headers` | `X-Forwarded-For` | By default the header only counts if the connection comes from a loopback, private, link-local or shared (`100.64.0.0/10`) address or a Unix socket, which is where a proxy is. Every other connection is the client itself. If the proxy reaches the server from a public address, set `TrustedProxies` to its addresses, or `Headers` to a header it always overwrites: without `TrustedProxies`, a header named here counts whoever sends it. |
| `advanced.ipAddress.trustedProxies` | `Advanced.ClientIP.TrustedProxies` | none | Lets the headers, also those named in `Headers`, count on connections from these addresses, besides the ones above. Every other connection is the client itself. A header with several addresses is read from the right up to the first that is not listed; without this setting it is ignored. `netx.ParseProxies` reads text. |
| `advanced.ipAddress.ipv6Subnet` | `Advanced.ClientIP.IPv6Subnet` | 64 | |
| `advanced.ipAddress.disableIpTracking` | `Advanced.ClientIP.Disabled` | off | |
| `advanced.trustedProxyHeaders` | `Advanced.TrustProxyHeaders` | off | |
| `advanced.useSecureCookies` | `Advanced.Cookies.Secure` | follows the scheme of the base URL | `On` or `Off`. |
| `advanced.cookiePrefix` | `Advanced.Cookies.Prefix` | `"better-auth"` | |
| `advanced.crossSubDomainCookies.enabled` | `Advanced.Cookies.CrossSubDomain` | off | |
| `advanced.crossSubDomainCookies.domain` | `Advanced.Cookies.Domain` | host of the base URL | |
| `advanced.crossSubDomainCookies.additionalCookies` | | | TypeScript ignores it. |
| `advanced.cookies`, `advanced.defaultCookieAttributes` | `Advanced.Cookies.Customize` | none | One function that may change the name and attributes of any cookie. |
| `advanced.disableCSRFCheck` | `Advanced.DisableCSRFCheck` | off | |
| `advanced.disableOriginCheck` | `Advanced.DisableOriginCheck` | off | |
| `advanced.database.generateId` | `Advanced.IDs` | `db.RandomIDs` | `"uuid"` is `db.UUIDs`, `"serial"` is `db.SerialIDs`, `false` is `db.DatabaseIDs`, a function is `db.CustomIDs(f)`. |
| `advanced.database.defaultFindManyLimit` | `Advanced.DefaultFindLimit` | 100 | Negative for no limit. |
| `advanced.database.joins` | | on | Sessions are always loaded with a join. |
| `advanced.database.validateSchema` | `Advanced.DisableSchemaCheck` | checks | *Inverted.* |
| `advanced.backgroundTasks.handler` | `Advanced.RunInBackground` | off | Work runs in goroutines that `auth.Close` waits for. |
| `advanced.skipTrailingSlashes` | `Advanced.IgnoreTrailingSlash` | off | |

Fields without a counterpart:

| Go | Default | Meaning |
|---|---|---|
| `HTTPClient` | 10 seconds timeout | Sends all outgoing requests. |
| `LookupHost` | `net.DefaultResolver` | Returns the addresses of a host that a stranger has named, before the server connects to it. |
| `Advanced.Development` | off | Relaxes checks that need a production setup. On if `BETTER_AUTH_ENV` is `development` or `test`. |
| `Advanced.PluralTables` | off | Appends an "s" to table names, the `usePlural` option of the TypeScript adapters. |
| `Advanced.MaxBodyBytes` | 10 MiB | Limits request bodies. Negative for no limit. |
| `Advanced.OriginCheckExempt` | none | Paths without origin check, which TypeScript only offers to plugins (`skipOriginCheck`). `/x/**` includes the paths below. |

## Tables and columns

`modelName`, `fields` and `additionalFields` are one value, `db.TableOptions`:

```go
User: betterauth.UserConfig{Table: db.TableOptions{
	Name:    "app_users",                          // modelName
	Columns: map[string]string{"email": "e_mail"}, // fields
	Extra: []*db.Column{ // additionalFields
		{Name: "locale", Kind: db.KindString, Nullable: true},
		{Name: "role", Kind: db.KindString, ReadOnly: true, Default: func() any { return "member" }, DefaultConst: true},
	},
}},
```

| TypeScript | Go |
|---|---|
| `type: "string"`, `"number"`, `"boolean"`, `"date"`, `"json"`, `"string[]"`, `"number[]"` | `Kind`: `KindString`, `KindInt` or `KindFloat`, `KindBool`, `KindTime`, `KindJSON`, `KindStrings`, `KindInts` |
| `type: ["a", "b"]` | `Kind: db.KindString, Enum: []string{"a", "b"}` |
| `required: false` | `Nullable: true` |
| `input: false` | `ReadOnly: true` |
| `returned: false` | `Hidden: true` |
| `fieldName`, `unique`, `index`, `bigint`, `sortable` | `DBName`, `Unique`, `Index`, `BigInt`, `Sortable` |
| `defaultValue`, `onUpdate` | `Default`, `OnUpdate`; set `DefaultConst` if the value is always the same, so that a migration can fill existing rows |
| `references` | `Ref: &db.Reference{Table: "user", Column: "id"}` |
| `transform.input`, `transform.output` | `Encode`, `Decode` |
| `validator.input` | `Validate` |

Values of these columns are in the `Extra` map of `User` and `Session`.

## Hooks

`Hooks.Before` and `Hooks.After` run around every endpoint and get the
`*betterauth.Request`. `r.Path` is the endpoint. An after hook that reacts to
sign-ins does not need a list of paths:

```go
Hooks: betterauth.EndpointHooks{After: func(ctx context.Context, r *betterauth.Request) error {
	if s := r.NewSession(); s != nil && s.Method == betterauth.MethodMagicLink {
		...
	}
	return nil
}},
```

A before hook of the database changes the value it gets instead of returning
new data, and cancels the write with an error:

```go
DatabaseHooks: betterauth.DatabaseHooks{
	User: betterauth.Hooks[betterauth.User]{
		BeforeCreate: func(ctx context.Context, u *betterauth.User) error {
			if strings.HasSuffix(u.Email, "@example.org") {
				return betterauth.ErrCancelWrite // return false in TypeScript
			}
			u.Name = strings.TrimSpace(u.Name)
			return nil
		},
		BeforeUpdate: func(ctx context.Context, change *betterauth.Update[betterauth.User]) error {
			delete(change.Set, "image") // the new values, by column
			old, err := change.Load(ctx) // the row, only read if a hook asks for it
			...
		},
	},
},
```

`betterauth.SourceFrom(ctx)` tells a hook for new users, accounts and sessions how
the user came to the server. After hooks run once the transaction has committed.
