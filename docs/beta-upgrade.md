# From 1.7 to 1.8

The branch `beta` follows the prereleases of Better Auth 1.8. This page lists
what changes for a server that was compatible with 1.7, in the names of this
module. The [upgrade guide of Better Auth](https://www.better-auth.com/docs/guides/1-8-upgrade-guide)
has the same changes for TypeScript.

Most of it concerns the OAuth provider. A server without that plugin has no new
columns, and can go straight to [Signing in](#signing-in).

## Before the new version starts

These steps have to come first, because they cannot be made up for later or
because requests fail without them.

### Resources with an empty list of scopes

**The meaning of an empty `allowedScopes` is reversed.** Up to 1.7 a resource of
the OAuth provider with the stored list `[]` refused every scope. In 1.8 an empty
list, like none at all, allows every scope. A resource that was closed that way is
open as soon as a server with 1.8 answers.

Look for such rows while all servers still run 1.7:

```sql
SELECT "identifier" FROM "oauthResource" WHERE "allowedScopes" = '[]';     -- PostgreSQL, SQLite, SQL Server
SELECT identifier FROM oauthResource WHERE JSON_LENGTH(allowedScopes) = 0; -- MySQL
```

```js
db.oauthResource.find({ allowedScopes: { $size: 0 } }) // MongoDB
```

For each of them either set `disabled` to true or store the scopes that it should
have. Both versions refuse a resource that is disabled, with the error
`invalid_target` instead of `invalid_scope`.

- Do it before the first server with 1.8 starts. That one stores `[]` for every
  resource it creates without `AllowedScopes`, and the rows can no longer be told
  apart. `API.GetResource` and `API.ListResources` of 1.8 return null for both.
- As long as servers of both versions share the database, they read the same row
  differently: 1.7 refuses all scopes of a resource that 1.8 has created without a
  list. Keep that time short.
- `AllowedScopes: []string{}` in `Config.Resources` is an error at startup, and
  `API.CreateResource` and `API.UpdateResource` answer it with 400. Leave the field out
  to allow all scopes, and set `Disabled` to refuse all.
- With the default `SeedMissing`, `Disabled` in `Config.Resources` does not reach a
  row that exists. Use `API.UpdateResource`, or `SeedMerge`.

### New columns

| Table | Columns |
|---|---|
| `oauthClient` | `expiresAt`, `sectorIdentifier`, `idTokenSignedResponseAlg`, `frontchannelLogoutUri`, `frontchannelLogoutSessionRequired`, `requirePushedAuthorizationRequests` |
| `oauthResource` | `accessTokenFormat` |
| `oauthRefreshToken` | `grantId`, `acr`, `amr` |
| `oauthAccessToken` | `grantId` with an index, `act`, `accessTokenClaims` |
| `deviceCode`, only with device codes of the OAuth provider | `referenceId`, `authTime`, `acr`, `amr` |

All of them are optional, so a server with 1.7 goes on working with the new
schema. Run the [migration](databases.md#migrations) first and deploy afterwards.
Without the columns the new version refuses all requests.

The new plugin [`ciba`](#requests-to-a-user-who-is-elsewhere) has the table
`cibaRequest`.

### Clients that sign assertions

A client that authenticates with `private_key_jwt` has to name the issuer of the
server in `aud`, and nothing else. The URL of an endpoint is refused with 401
`invalid_client`, and the description says which value is expected. Only
`/oauth2/client/rotate-keys` still wants its own URL.

If you cannot change all clients in time, set `Assertions.AcceptEndpoint`. It
accepts what 1.7 did. Remove it afterwards, since another server can then use an
assertion that was made for it.

### The page for device codes

Users approve device codes of the OAuth provider on its own pages: login, choice of
the account, consent. `/device/approve` and `/device/deny` refuse such codes. Deploy
the following together with the new version:

- The page at `VerificationURI` sends the browser to
  `/oauth2/authorize?user_code=<code>`.
- The consent page shows the `user_code` from its query.
- The browser comes back to the page at `VerificationURI` with `status=approved`,
  `status=denied`, or `error` and `error_description`.

The plugin `deviceauthorization` alone, without `oauthprovider`, works as before.

## Tokens of the OAuth provider

### Revocation ends a grant

A grant is everything that comes from one authorization: the tokens for one code,
one device code. Tokens now know their grant, and what ends it ends all of them,
also those of a request that is still running, which fails with `invalid_grant`.

| Event | Up to 1.7 | 1.8 |
|---|---|---|
| Refresh token revoked | Access tokens made with exactly this token | All tokens of the grant |
| Refresh token used twice | All refresh tokens that the client has for the user | All tokens of the grant. Other devices of the user stay signed in |
| Code used twice | Tokens of the code | The same, but only if the client that got the code presents it, with its verifier. The server remembers a code for as long as a refresh token lives, not only until the code expires |
| Consent deleted | Nothing | All tokens of the user and client that were issued for the consent. If that fails, the consent stays |
| Password reset | Tokens without `offline_access` | All tokens of the user, if `EmailPassword.RevokeSessionsOnReset` is set. `DisableRevokeOnPasswordReset` turns that off |

- Tokens from before the upgrade belong to no grant. For them the old, wider rules
  hold until the next refresh.
- JWT access tokens stay valid until they expire. `RevocableJWTs` changes that for
  new ones, but only where the provider is asked: introspection, UserInfo and
  `Plugin.VerifyRequest`. An API that only checks signatures does not notice.
- `OnTokenRevoked` is told about revoked tokens and grants. It does not run for
  deleted consents, password resets and sessions that have ended.
- Every revocation writes a row to the table `verification`. With a secondary
  storage alone, a row that the storage drops makes a revoked JWT valid again.

### Answers that differ

| Request | Up to 1.7 | 1.8 |
|---|---|---|
| Revocation of an unknown token, or one that is revoked already | 400 `invalid_request` | 200 |
| Revocation of a token of another client | 400 | 400 for a client with a secret, 200 without one. The token stays valid |
| Wrong `token_type_hint` | Token not found | Token found |
| JWT with a wrong signature | 500 | 200 for revocation, `{"active": false}` for introspection, 401 at UserInfo |
| Refresh token without the configured prefix | 400 `invalid_token` | 400 `invalid_grant` |
| UserInfo with a token without `openid` | 400 `invalid_scope` | 403 `insufficient_scope` |
| UserInfo with a token but no `Bearer` or `DPoP` in front | Accepted | 401 |
| A parameter that is sent twice | Accepted | 400 `invalid_request`, except for `resource` and `audience` |
| Malformed `resource` | `invalid_request` | `invalid_target` |

A parameter without a value counts as not sent.

### Codes follow the consent

A code or approved device code is only worth something as long as the consent of the
user covers it. If the user has deleted or narrowed the consent in between, the
token endpoint answers `invalid_grant`. Clients with `SkipConsent` are exempt.

### Requests that come at the same time

- With a `ReuseInterval`, two equal refreshes at the same time get the same answer.
  The second one waits for the first, for up to five seconds. Before, it failed.
- A DPoP proof is checked before the code is used. After `invalid_dpop_proof` the
  client can try again with the same code and a new proof.

### What tokens contain

- `iss` is the issuer of the discovery document: without a slash at the end,
  default port, query and fragment, and with a host in lower case. If
  `Config.BaseURL` or the issuer of the jwt plugin is written differently, `iss`
  changes. An API that compares it with the old value has to change, and should
  accept both until the last old token has expired. This server accepts both.
- The provider sets the claims `act`, `reference_id` and `ba_sub` itself, and
  `grant_id` with `RevocableJWTs`. Values from `AccessTokenClaims`, an extension or a
  resource are dropped and logged. Give such a claim another name.
- An access token must have the type `at+jwt` in its header. All that the provider
  has signed do. A `Signer` of the jwt plugin has to put `SignRequest.Type` into
  the header; the server logs a reminder at startup.
- UserInfo leaves out `name` and `picture` if they are empty.
- Tokens for the client itself are bound to the certificate or key that a
  `ClientAuthenticator` returns. A `Confirmation` has to have exactly one of the two.

### Order of the callbacks

`ResponseFields` and `IDTokenClaims` of extensions now run when the code has been
used, so an error there costs the user the code. To refuse tokens, use the new
`BeforeIssue`, which runs earlier and for all grants.

## Clients of the OAuth provider

- **Secrets expire.** `Registration.SecretExpiresIn` and `client_secret_expires_at`
  had no effect in 1.7. Now they are stored, and an old secret is refused with
  `invalid_client`. Clients from before the upgrade have no date.
- **Requests without `scope`** get the scopes of the client that are also in
  `Registration.Scopes`. Before, they got all scopes of the client.
- **Accepting a consent adds** to what the user has accepted earlier. What the page
  offers and the user leaves out is taken away. To narrow a consent otherwise, use
  `API.UpdateConsent`.
- **Post-logout URIs** that the owner of a client adds must have the scheme, host
  and port of one of its redirect URIs.
- **An empty `metadata`** in an update clears it. null clears a logout URI.
- **Keys at a `jwks_uri`** are loaded again for an unknown key at most once a minute.
  Clients should publish a new key five minutes before they sign with it.
- **Back-channel logout** looks up the host before each delivery and skips one with
  an internal address, with a warning in the log. For clients in your own network,
  add their origin to `Config.TrustedOrigins`.
- **Pairwise subjects** of new clients with loopback or private redirect URIs no
  longer coincide. Existing clients keep theirs.
- `PostLogin.Reference` runs once for each consent instead of twice.

New and off by default: `PushedRequests`, `DPoP.Nonce`, `PairwiseAccessTokens`,
`AccessTokenFormat`, `Lifetimes.ForGrant`, `BeforeAuthorization`, `AuthContext`,
`Registration.AllowEndSession`, and front-channel logout for clients that register a
URI for it.

## APIs that accept tokens

- An `Authorization` header with another scheme than Bearer or DPoP counts as none:
  401 without an `error`.
- A request without a token gets two challenges, one for Bearer and one for DPoP.
  Do not compare the whole `WWW-Authenticate` header in tests.
- `Plugin.IntrospectAccessToken` returns an inactive token instead of an error for one
  that it does not know.
- `Plugin.RequireAccessToken` refuses tokens that are bound to a key, since it does
  not see the proof.
- For an API in the same process, set `Introspect` of `oauth.AccessTokenConfig` to
  `Plugin.Introspect`. Then opaque tokens work, and a revoked one fails at once.

In an endpoint of a plugin use `Plugin.VerifyRequest`. It checks token, proof,
audience and scopes, and its errors are finished answers. Without an audience it
fails, unless `AnyAudience` is set:

```go
claims, err := provider.VerifyRequest(ctx, r, oauthprovider.ResourceRequest{
	Audience: "https://api.example.com",
	Scopes:   []string{"reports:read"},
})
```

### MCP servers

`Plugin.Protect` and `Plugin.AccessTokenVerifier` of the plugin `mcp` look up every
token in the records of the provider. Up to 1.7 they only checked the signature.

- Opaque tokens work. A token that was revoked, or whose session, user or client is
  gone, fails at once with `token inactive`.
- This costs database queries for each request. To check signatures only, set `Keys` of
  `oauth.AccessTokenConfig` to the `PublishedKeys` of the jwt plugin. A server with
  `DynamicBaseURL` or without a base URL does that by itself.
- `AccessToken.Subject` is the `sub` that the client knows. For clients with pairwise
  subjects it is not the id of the user. `Plugin.IntrospectAccessToken` returns that.
- If `DPoP.Nonce.Required` is set for the provider, the MCP server demands nonces as
  well. It can have its own ones in `DPoP.Nonces` of the verifier.

### Clients with a metadata document

These changes concern the plugin `cimd`.

- `AllowDocument` is asked for every request that needs the document, also while another
  one is fetching it. A refusal is always 400 `invalid_client` and no longer counts for
  the limits.
- Members that an extension of the provider declares, such as those of `ciba`, are
  kept with the client, checked, and replaced when the document changes. So are the
  new members for pushed requests, front-channel logout and the algorithm of ID tokens.
- A refresh never changes whether a client may end sessions
  (`Registration.AllowEndSession`). If it may, its post-logout URIs are checked.
- Servers for several tenants can share the documents and the limits with one
  `cimd.NewResolver`. `Resolver.Document` also shows a document without storing a
  client.

## New ways to get tokens

Both are off until you add the plugin.

### Requests to a user who is elsewhere

With the plugin `ciba`, a client asks a user for permission who does not sit in front
of it, such as an agent on the phone. The user gets a message from you and approves on
the consent page of the provider (OpenID Connect CIBA). It needs the provider or `mcp`
next to it:

```go
ciba.New(ciba.Config{
	ResultPage: "/approved",
	Notify: func(ctx context.Context, n ciba.Notification) error {
		return mail(ctx, n.User.Email, n.ClientName+" asks for your permission", n.URL)
	},
})
```

- A client needs a secret or keys, the grant type `ciba.GrantType` and
  `backchannel_token_delivery_mode` in its metadata. `poll` is allowed by default;
  `ping` has to be added to `Modes`. Better Auth has no `push`.
- The consent page should show `binding_message`, `actor` and `authorization_details`
  from its query. It is shown for every request, also to clients with `SkipConsent`.
- `FindUser` decides whom a `login_hint` means. The default looks for the address, so
  that a client can find out who has an account.
- For a page or an app of your own set `ApprovalPage` or `DisableApprovalLink`, and call
  `API.GetRequest` and `API.Decide`. `Decide` believes what it is told: pass only the
  user of a session.
- A ping goes to an address that the client has chosen. Hosts with an internal address
  are skipped, unless `Config.TrustedOrigins` contains them.

### Tokens for another API

With `oauthprovider.NewTokenExchange`, an API that calls another one for its user
exchanges the access token it has got for one that the other API accepts (RFC 8693).
The new token has no scope that the old one lacks, and ends with it and with the
session. The user must have consented to it, unless the client skips that.

- The client of the API needs the grant type `oauthprovider.GrantTokenExchange` and a
  link to both resources.
- `Allow` can refuse an exchange. `MaxActors` limits how many parties can act for a user
  one after the other, 1 by default. `PublicClients` lets clients without a secret
  exchange their own tokens, if these are bound to a DPoP key.
- A revoked session or a deleted consent ends the new tokens like all others.

## Signing in

- **One Tap** needs a nonce of the server. The JavaScript client gets it by itself.
  Whoever calls `/one-tap/callback` directly has to fetch one from
  `/one-tap/nonce`, pass it to Google and send it along. It works once.
- **Opaque tokens with a nonce** are refused by `/sign-in/social` and
  `/link-social`, because nothing in them could be compared with it.
- `RequireIssuedNonce` of a social provider demands nonces of the server for its ID
  tokens as well. It is off by default.
- **Linking an account** needs the session that has started it, up to the end.
- **API keys that act as a session** are refused where the user has to be signed in:
  second factors, backup codes, phone number, passkeys, device codes, invitations and
  linking.
- **Twitch and Paybin** take the profile from their UserInfo endpoint. If a client
  posts an ID token, it has to send the access token as well.
- **Polar** accounts are identified by `sub`.
- Discord, Google and PayPal count an address as not verified if they say nothing
  about it.

### Generic OAuth

- The discovery document has to name the issuer that `DiscoveryURL` belongs to, or
  the provider is left out with an error in the log. If the URL is not a well-known
  one, or the provider publishes under another name, set `Issuer`.
- Assertions are made for the issuer, no longer for the token endpoint. If a
  provider insists on the latter, use `AudienceTokenEndpoint` in
  `oauth.AssertionOptions`. `genericoauth.Okta` and `genericoauth.MicrosoftEntraID`
  do.
- Pushed authorization requests are used if the document demands them.

### Phone numbers

- Another account can hold a number without having verified it. To verify that one,
  you need its session, or the cookie of a sign-in with its password. With
  `updatePhoneNumber` the number moves to the user who proves it.
- With `RequireVerification`, a sign-in checks the password first, and `Send` has to
  be set.
- The password can only be reset with a number that is verified.

### Single sign-on

- **SAML:** the NameID counts as the address of the user only if its format is
  `urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress`. Without an address the
  sign-in ends with `error=missing_user_info`; the log names the format. Before the
  upgrade, let the provider send an attribute `email`, name another one in
  `SAMLMapping.Email`, or set the address in `MapProfile`.
- A user without a name gets the address as the name, not the NameID.
- `AssertionAudience` makes assertions for the issuer. A server with 1.8 demands
  that, so set it to `oauth.AudienceIssuer` for one.

### Other plugins

- **Passkeys:** new ones with ES384, ES512, PS256, PS384, PS512, RS384, RS512 or RS1
  are refused unless `Registration.Algorithms` lists them. Existing ones go on
  working. ML-DSA-44 is offered first if the program can verify it.
- **Electron:** the app gets its code when the second factor and all other hooks are
  through, and only as long as the session in the browser exists.
- **Device codes:** of two decisions at the same time the first one counts. The other
  one fails with `invalid_request`. A poll after the end gets `expired_token`, also if
  it comes too early.

## Changes in the Go API

| Up to 1.7 | 1.8 |
|---|---|
| `oauth.SignedAssertion(key, lifetime)` | `oauth.SignedAssertion(key, oauth.AssertionOptions{Lifetime: lifetime})` |
| `ConsumeAssertion(..., audience)`, `Assertion.Audience` | `ConsumeAssertion(..., a.Audiences...)`, `Assertion.Audiences` |
| `oauthprovider.ResponseInput` | `oauthprovider.Issuance` |
| `UpdateClientInput.Update` is a `ClientMetadata` | It is a `ClientUpdate`, with `ClientChanges` inside |
| `AdminCreateClientInput.SecretExpiresAt` is an `any` | It is a `*SecretExpiry` |
| `deviceauthorization.Plugin.Redeem` | `PrepareRedemption`, then `Redemption.Claim` |
| `deviceauthorization.Grant.Describe` | `Grant.CheckApproval`, and `Plugin.Decide` for pages of your own |
| `twofactor.Plugin.RequiresSecondFactor` | `Request.PendingUser`. Hooks no longer see a session that waits for a second factor |
| `oauthprovider.Grant.Policy` | `oauthprovider.Plugin.AllowedScopes`, which also returns the scopes that are left |
| `sso.Config.LookupHost` | `betterauth.Config.LookupHost` |

- `Plugin.IssueTokens` refuses to run inside a transaction of the caller: it could not
  see that somebody revokes the grant at the same time. Put what has to be used up
  into `Issue.Consume`, and conditions that may change meanwhile into
  `Issue.Recheck`.
- A plugin with a grant or an approval of its own, like `ciba`, finds what the endpoints
  of the provider do in `Plugin.RecheckConsent`, `Plugin.SupportsACR`,
  `CheckDeliveryURI`, `ReadForm` and `InvalidForm`.
- An after hook runs once the second factor is through. A plugin that has given out
  tokens of its own can end them with `Registry.OnPasswordReset`.
