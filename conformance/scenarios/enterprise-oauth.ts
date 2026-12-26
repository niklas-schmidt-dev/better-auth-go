import { createHash } from "node:crypto";
import { createLocalJWKSet, decodeJwt, jwtVerify } from "jose";
import type { Browser, Reply } from "../src/browser.ts";
import { type Context, password, scenario } from "../src/scenario.ts";
import { keySet, signToken } from "../src/world/keys.ts";
import { decideDevice } from "../src/flows.ts";

const redirectURI = "https://client.example.com/callback";
const verifier = "verifier-0123456789-0123456789-0123456789-abc";
const challenge = createHash("sha256").update(verifier).digest("base64url");
const machine = { origin: null, "sec-fetch-site": null, "sec-fetch-mode": null, "sec-fetch-dest": null };
const basic = (id: string, secret: string) => `Basic ${Buffer.from(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`).toString("base64")}`;

for (const config of ["oauth-provider", "oauth-provider-strict", "mcp", "oauth-device"]) {
	scenario(config, "schema and seeds", async (t) => {
		t.observe("structure", await t.db.structure());
		await t.browser().request("/get-session");
	});
}

async function register(browser: Browser, metadata: Record<string, unknown> = {}): Promise<any> {
	const reply = await browser.request("/oauth2/register", { json: { client_name: "Test Client", redirect_uris: [redirectURI], grant_types: ["authorization_code", "refresh_token"], ...metadata }, headers: machine });
	if (reply.status >= 400) throw new Error(`registration failed: ${reply.text}`);
	return reply.body;
}

const authorizePath = (client: { client_id: string }, params: Record<string, string | undefined> = {}) =>
	`/oauth2/authorize?${new URLSearchParams(Object.entries({ response_type: "code", client_id: client.client_id, redirect_uri: redirectURI, scope: "openid profile email offline_access", state: "client-state", nonce: "client-nonce", code_challenge: challenge, code_challenge_method: "S256", ...params }).filter((e): e is [string, string] => e[1] !== undefined))}`;

/** Reads the query that the login and consent pages have to send back. */
const pageQuery = (location: string) => new URL(location, "http://localhost:3000").search.slice(1);
const codeOf = (url: string) => new URL(url).searchParams.get("code") ?? undefined;

const token = (browser: Browser, client: any, form: Record<string, string>, label?: string) =>
	browser.request("/oauth2/token", { form: client.client_secret ? form : { client_id: client.client_id, ...form }, headers: { ...machine, ...(client.client_secret ? { authorization: basic(client.client_id, client.client_secret) } : {}) }, label });

/** Runs the flow with sign-in and consent, and returns the code. */
async function authorize(t: Context, browser: Browser, client: any, params: Record<string, string | undefined> = {}): Promise<string> {
	let reply = await browser.open(authorizePath(client, params));
	if (reply.location?.startsWith("/login") || reply.location?.includes("/login?")) {
		const signedIn = await browser.request("/sign-in/email", { json: { email: "ada@example.com", password, oauth_query: pageQuery(reply.location) } });
		reply = { ...reply, location: signedIn.body.url ?? signedIn.location };
	}
	if (reply.location?.includes("/consent?")) {
		const consent = t.status(await browser.request("/oauth2/consent", { json: { accept: true, oauth_query: pageQuery(reply.location) } }), 200);
		reply = { ...reply, location: consent.body.url };
	}
	const code = reply.location && codeOf(reply.location);
	t.check(code, `a code, got ${reply.location}`);
	return code as string;
}

scenario("oauth-provider", "discovery documents", async (t) => {
	const browser = t.browser();
	for (const path of ["/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"]) {
		await browser.request(path);
		await browser.root(path);
		await browser.root(`${path}/api/auth`);
		await browser.root(`/api/auth${path}`, { method: "HEAD" });
	}
	await browser.request("/jwks");
	await t.call("getOpenIdConfig");
	await t.call("getOAuthServerConfig");
});

scenario("oauth-provider", "authorization code flow", async (t) => {
	await t.signUp(t.browser());
	const browser = t.browser();
	const app = t.browser();
	const client = await register(app);
	const code = await authorize(t, browser, client);
	const tokens = t.status(await token(app, client, { grant_type: "authorization_code", code, redirect_uri: redirectURI, code_verifier: verifier }), 200).body;
	const jwks = (await app.request("/jwks")).body;
	const id = await jwtVerify(tokens.id_token, createLocalJWKSet(jwks), { audience: client.client_id, currentDate: new Date(t.now()) });
	t.observe("id token", id.payload);
	const bearer = { ...machine, authorization: `Bearer ${tokens.access_token}` };
	t.status(await app.request("/oauth2/userinfo", { headers: bearer }), 200);
	await app.request("/oauth2/userinfo", { form: { access_token: tokens.access_token }, headers: machine });
	await app.request("/oauth2/userinfo", { headers: { ...machine, authorization: "Bearer unknown" } });
	await app.request("/oauth2/userinfo", { headers: machine });
	await token(app, client, { grant_type: "authorization_code", code, redirect_uri: redirectURI, code_verifier: verifier }, "code used twice");
	await app.request("/oauth2/userinfo", { headers: bearer, label: "userinfo after the replay" });

	// The second time there is no login and no consent.
	const direct = t.status(await browser.open(authorizePath(client)), 302);
	const again = t.status(await token(app, client, { grant_type: "authorization_code", code: codeOf(direct.location!)!, redirect_uri: redirectURI, code_verifier: verifier }), 200).body;
	const refreshed = t.status(await token(app, client, { grant_type: "refresh_token", refresh_token: again.refresh_token }), 200).body;
	await token(app, client, { grant_type: "refresh_token", refresh_token: refreshed.refresh_token, scope: "openid" }, "narrower scope");
	await token(app, client, { grant_type: "refresh_token", refresh_token: refreshed.refresh_token, scope: "openid items:write" }, "wider scope");
	await token(app, client, { grant_type: "refresh_token", refresh_token: again.refresh_token }, "old refresh token");
	await token(app, client, { grant_type: "refresh_token", refresh_token: "unknown" });
	t.data(await browser.client.getSession());
});

scenario("oauth-provider", "code exchange errors", async (t) => {
	await t.signUp(t.browser());
	const browser = t.browser();
	const app = t.browser();
	const client = await register(app);
	const other = await register(app, { client_name: "Other" });
	const base = { grant_type: "authorization_code", redirect_uri: redirectURI, code_verifier: verifier };
	const attempts: [string, any, Record<string, string>][] = [
		["wrong verifier", client, { code_verifier: `${verifier}x` }],
		["no verifier", client, { code_verifier: "" }],
		["other redirect_uri", client, { redirect_uri: "https://client.example.com/other" }],
		["other client", other, {}],
		["wrong secret", { ...client, client_secret: "wrong" }, {}],
		["unknown client", { client_id: "unknown", client_secret: "x" }, {}],
		["unknown grant", client, { grant_type: "password" }],
	];
	for (const [label, who, change] of attempts) await token(app, who, { ...base, code: await authorize(t, browser, client), ...change }, label);
	await token(app, client, base, "no code");
	await token(app, client, { ...base, code: "unknown" }, "unknown code");
	const late = await authorize(t, browser, client);
	await t.advance("11m");
	await token(app, client, { ...base, code: late }, "expired code");
	await app.request("/oauth2/token", { json: { ...base, client_id: client.client_id, client_secret: client.client_secret }, headers: machine, label: "json body" });
	await app.request("/oauth2/token", { form: { ...base, code: "x", client_id: client.client_id, client_secret: client.client_secret }, headers: machine, label: "secret in the body" });
	await app.request("/oauth2/token", { form: { ...base, code: "x", client_id: client.client_id }, headers: machine, label: "no secret" });
	await app.request("/oauth2/token", { method: "POST", headers: machine });
});

scenario("oauth-provider", "authorization request errors", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const client = await register(t.browser());
	for (const [label, params] of Object.entries<Record<string, string | undefined>>({
		"unknown client": { client_id: "unknown" },
		"no client": { client_id: undefined },
		"other redirect_uri": { redirect_uri: "https://evil.example.net/callback" },
		"redirect_uri with query": { redirect_uri: `${redirectURI}?x=1` },
		"no redirect_uri": { redirect_uri: undefined },
		"response type token": { response_type: "token" },
		"no response type": { response_type: undefined },
		"unknown scope": { scope: "openid admin" },
		"no scope": { scope: undefined },
		"no challenge": { code_challenge: undefined, code_challenge_method: undefined },
		"plain challenge": { code_challenge_method: "plain" },
		"no state": { state: undefined },
		"prompt none": { prompt: "none" },
		"prompt login": { prompt: "login" },
		"prompt consent": { prompt: "consent" },
		"prompt none login": { prompt: "none login" },
		"prompt create": { prompt: "create" },
		"max_age 0": { max_age: "0" },
		"max_age 3600": { max_age: "3600" },
		"unknown resource": { resource: "https://unknown.example.com" },
		"request object": { request: "x.y.z" },
		"claims": { claims: JSON.stringify({ userinfo: { email: { essential: true } }, id_token: { email: null } }) },
	})) await browser.open(authorizePath(client, params), { label: `authorize: ${label}` });
	const visitor = t.browser();
	await visitor.open(authorizePath(client, { prompt: "none" }), { label: "signed out, prompt none" });
	const login = await visitor.open(authorizePath(client), { label: "signed out" });
	const query = pageQuery(login.location!);
	await visitor.request("/sign-in/email", { json: { email: "ada@example.com", password, oauth_query: query.replace("state=client-state", "state=changed") }, label: "changed query" });
	await visitor.request("/oauth2/consent", { json: { accept: true, oauth_query: query }, label: "consent while signed out" });
	const consent = await browser.open(authorizePath(client), { label: "consent page" });
	await browser.request("/oauth2/consent", { json: { accept: false, oauth_query: pageQuery(consent.location!) }, label: "deny" });
	await browser.request("/oauth2/consent", { json: { accept: true, scope: "openid", oauth_query: pageQuery(consent.location!) }, label: "accept less" });
	await browser.request("/oauth2/consent", { json: { accept: true, oauth_query: "garbage" } });
	await browser.request("/oauth2/consent", { json: { accept: true } });
	await browser.request("/oauth2/consents", { json: {} });
	t.data({ data: (await browser.request("/oauth2/get-consents")).body, error: null });
});

scenario("oauth-provider", "resources, introspection and revocation", async (t) => {
	await t.signUp(t.browser());
	const browser = t.browser();
	const app = t.browser();
	const client = await register(app, { scope: "openid offline_access items:read" });
	const resource = "https://api.example.com";
	const code = await authorize(t, browser, client, { scope: "openid offline_access items:read", resource });
	const tokens = t.status(await token(app, client, { grant_type: "authorization_code", code, redirect_uri: redirectURI, code_verifier: verifier, resource }), 200).body;
	const jwks = (await app.request("/jwks")).body;
	const access = await jwtVerify(tokens.access_token, createLocalJWKSet(jwks), { currentDate: new Date(t.now()) });
	t.observe("access token", { header: access.protectedHeader, payload: access.payload });
	const authorization = basic(client.client_id, client.client_secret);
	const call = (path: string, form: Record<string, string>, label: string, headers: Record<string, string> = { authorization }) => app.request(path, { form, headers: { ...machine, ...headers }, label });
	await call("/oauth2/introspect", { token: tokens.access_token }, "introspect access token");
	await call("/oauth2/introspect", { token: tokens.refresh_token, token_type_hint: "refresh_token" }, "introspect refresh token");
	await call("/oauth2/introspect", { token: tokens.refresh_token }, "introspect without hint");
	await call("/oauth2/introspect", { token: "unknown" }, "introspect unknown");
	await call("/oauth2/introspect", { token: tokens.access_token }, "introspect without client", {});
	const other = await register(app, { client_name: "Other" });
	await call("/oauth2/introspect", { token: tokens.refresh_token }, "introspect as another client", { authorization: basic(other.client_id, other.client_secret) });
	await call("/oauth2/revoke", { token: tokens.refresh_token }, "revoke as another client", { authorization: basic(other.client_id, other.client_secret) });
	await call("/oauth2/revoke", { token: tokens.refresh_token, token_type_hint: "refresh_token" }, "revoke");
	await call("/oauth2/revoke", { token: "unknown" }, "revoke unknown");
	await call("/oauth2/introspect", { token: tokens.refresh_token }, "introspect revoked");
	await token(app, client, { grant_type: "refresh_token", refresh_token: tokens.refresh_token }, "refresh revoked");
	await t.advance("2h");
	await call("/oauth2/introspect", { token: tokens.access_token }, "introspect expired");
});

scenario("oauth-provider", "client credentials and admin clients", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const admin = browser;
	const app = t.browser();
	const created = t.status(await t.call("adminCreateOAuthClient", { headers: admin.session, body: { client_name: "Service", redirect_uris: [redirectURI], grant_types: ["client_credentials", "authorization_code"], scope: "openid items:read items:write", client_credentials_scopes: ["items:read"], skip_consent: true, enable_end_session: true, metadata: { team: "a" } } }), 201).body;
	await token(app, created, { grant_type: "client_credentials", scope: "items:read" }, "client credentials");
	await token(app, created, { grant_type: "client_credentials" }, "default scopes");
	await token(app, created, { grant_type: "client_credentials", scope: "items:write" }, "scope that is not allowed");
	await token(app, created, { grant_type: "client_credentials", scope: "openid" }, "user scope");
	await token(app, created, { grant_type: "client_credentials", scope: "items:read", resource: "https://api.example.com" }, "for a resource");
	const direct = await browser.open(authorizePath(created, { scope: "openid items:read" }), { label: "trusted client needs no consent" });
	t.check(codeOf(direct.location!), "a code at once");
	await t.call("adminUpdateOAuthClient", { headers: admin.session, body: { client_id: created.client_id, update: { client_name: "Renamed", disabled: true } } });
	await token(app, created, { grant_type: "client_credentials" }, "disabled client");
	await browser.open(authorizePath(created), { label: "authorize for a disabled client" });
	await t.call("adminCreateOAuthClient", { headers: admin.session, body: { client_name: "Broken", redirect_uris: ["javascript:alert(1)"] } });
	await t.call("adminListOAuthResources", { headers: admin.session });
	await t.call("adminCreateOAuthResource", { headers: admin.session, body: { identifier: "https://files.example.com", name: "Files", accessTokenTtl: 120, allowedScopes: ["items:read"], customClaims: { env: "test" } } });
	await t.call("adminGetOAuthResource", { headers: admin.session, params: { identifier: "https://files.example.com" } });
	await t.call("adminUpdateOAuthResource", { headers: admin.session, params: { identifier: "https://files.example.com" }, body: { disabled: true } });
	const link = { headers: admin.session, params: { identifier: "https://files.example.com", client_id: created.client_id } };
	await t.call("adminLinkClientResource", link);
	await t.call("adminLinkClientResource", link);
	await t.call("adminUnlinkClientResource", link);
	await t.call("adminUnlinkClientResource", link);
	await t.call("adminDeleteOAuthResource", { headers: admin.session, params: { identifier: "https://files.example.com" } });
});

scenario("oauth-provider", "manage clients and consents", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const created = t.status(await browser.request("/oauth2/create-client", { json: { client_name: "Mine", redirect_uris: [redirectURI], client_uri: "https://client.example.com", contacts: ["ops@example.com"] } }), 201).body;
	t.check(created.client_secret, "a secret");
	await browser.request("/oauth2/get-client", { query: { client_id: created.client_id } });
	await browser.request("/oauth2/get-clients");
	await browser.request("/oauth2/public-client", { query: { client_id: created.client_id } });
	await browser.request("/oauth2/update-client", { json: { client_id: created.client_id, update: { client_name: "Still mine", redirect_uris: [redirectURI, "https://client.example.com/second"] } } });
	const rotated = t.status(await browser.request("/oauth2/client/rotate-secret", { json: { client_id: created.client_id } }), 200).body;
	t.check(rotated.client_secret !== created.client_secret, "a new secret");
	const code = await authorize(t, browser, created);
	await token(t.browser(), created, { grant_type: "authorization_code", code, redirect_uri: redirectURI, code_verifier: verifier }, "old secret");
	const consents = t.status(await browser.request("/oauth2/get-consents"), 200).body;
	t.check(consents.length === 1, "one consent");
	await browser.request("/oauth2/get-consent", { query: { id: consents[0].id } });
	await browser.request("/oauth2/update-consent", { json: { id: consents[0].id, update: { scopes: ["openid"] } } });
	const eve = t.browser();
	await t.signUp(eve, "eve@example.com");
	for (const [path, init] of [["/oauth2/get-client", { query: { client_id: created.client_id } }], ["/oauth2/update-client", { json: { client_id: created.client_id, update: { client_name: "Eve's" } } }], ["/oauth2/client/rotate-secret", { json: { client_id: created.client_id } }], ["/oauth2/delete-client", { json: { client_id: created.client_id } }], ["/oauth2/get-consent", { query: { id: consents[0].id } }], ["/oauth2/delete-consent", { json: { id: consents[0].id } }]] as const) await eve.request(path, { ...init, label: `as another user: ${path}` });
	await browser.request("/oauth2/delete-consent", { json: { id: consents[0].id } });
	await browser.request("/oauth2/delete-client", { json: { client_id: created.client_id } });
	await browser.request("/oauth2/get-client", { query: { client_id: created.client_id } });
	await t.browser().request("/oauth2/get-clients");
	await t.browser().request("/oauth2/public-client", { query: { client_id: created.client_id } });
});

scenario("oauth-provider", "dynamic registration", async (t) => {
	const app = t.browser();
	for (const [label, metadata] of Object.entries<Record<string, unknown>>({
		public: { token_endpoint_auth_method: "none", redirect_uris: ["http://127.0.0.1:8080/callback"], application_type: "native" },
		"secret post": { token_endpoint_auth_method: "client_secret_post" },
		"all fields": { client_uri: "https://client.example.com", logo_uri: "https://client.example.com/logo.png", contacts: ["a@example.com"], tos_uri: "https://client.example.com/tos", policy_uri: "https://client.example.com/policy", software_id: "s", software_version: "1", post_logout_redirect_uris: ["https://client.example.com/bye"], scope: "openid profile" },
		"unknown scope": { scope: "openid admin" },
		"no redirect_uris": { redirect_uris: undefined },
		"empty redirect_uris": { redirect_uris: [] },
		"http redirect": { redirect_uris: ["http://client.example.com/callback"] },
		"custom scheme": { redirect_uris: ["com.example.app:/callback"], application_type: "native" },
		"script redirect": { redirect_uris: ["javascript:alert(1)"] },
		"fragment in redirect": { redirect_uris: [`${redirectURI}#x`] },
		"unknown grant": { grant_types: ["password"] },
		"skip consent": { skip_consent: true },
		"unknown auth method": { token_endpoint_auth_method: "magic" },
		"private key": { token_endpoint_auth_method: "private_key_jwt", jwks: await keySet() },
		"private key without keys": { token_endpoint_auth_method: "private_key_jwt" },
		pairwise: { subject_type: "pairwise" },
	})) await app.request("/oauth2/register", { json: { client_name: "Test", redirect_uris: [redirectURI], ...metadata }, headers: machine, label: `register: ${label}` });
	await app.request("/oauth2/register", { json: [], headers: machine });
	await app.request("/oauth2/register", { form: { client_name: "x" }, headers: machine });
});

scenario("oauth-provider", "private key client", async (t) => {
	await t.signUp(t.browser());
	const browser = t.browser();
	const app = t.browser();
	const client = await register(app, { token_endpoint_auth_method: "private_key_jwt", jwks: await keySet() });
	let n = 0;
	const assertion = (claims: Record<string, unknown> = {}) => {
		const now = Math.floor(t.now() / 1000);
		return signToken({ iss: client.client_id, sub: client.client_id, aud: `${t.baseURL}/api/auth`, iat: now, exp: now + 60, jti: `jti-${++n}`, ...claims });
	};
	const exchange = async (label: string, client_assertion: string) =>
		app.request("/oauth2/token", { form: { grant_type: "authorization_code", code: await authorize(t, browser, client), redirect_uri: redirectURI, code_verifier: verifier, client_id: client.client_id, client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", client_assertion }, headers: machine, label });
	const valid = await assertion();
	t.status(await exchange("valid assertion", valid), 200);
	await exchange("replayed assertion", valid);
	await exchange("expired assertion", await assertion({ exp: Math.floor(t.now() / 1000) - 60 }));
	await exchange("other audience", await assertion({ aud: "https://evil.example.net" }));
	await exchange("token endpoint as audience", await assertion({ aud: `${t.baseURL}/api/auth/oauth2/token` }));
	await exchange("two audiences", await assertion({ aud: [`${t.baseURL}/api/auth`, "https://evil.example.net"] }));
	await exchange("other subject", await assertion({ sub: "other" }));
	await exchange("garbage", "garbage");
	const rotate = async (label: string, client_assertion: string, jwks: unknown) => app.request("/oauth2/client/rotate-keys", { json: { client_assertion, client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", jwks }, headers: machine, label });
	const audience = `${t.baseURL}/api/auth/oauth2/client/rotate-keys`;
	await rotate("rotate with an assertion for the issuer", await assertion(), await keySet());
	await rotate("rotate keys", await assertion({ aud: audience }), await keySet());
	await rotate("rotate to nothing", await assertion({ aud: audience }), { keys: [] });
	await rotate("rotate without a valid assertion", "garbage", await keySet());
});

scenario("oauth-provider", "sign up during authorization", async (t) => {
	const browser = t.browser();
	const client = await register(t.browser());
	const start = await browser.open(authorizePath(client, { prompt: "create" }));
	t.check(start.location?.includes("/register?"), `the sign-up page, got ${start.location}`);
	const query = pageQuery(start.location!);
	await t.browser().request("/oauth2/public-client-prelogin", { json: { client_id: client.client_id, oauth_query: query } });
	await t.browser().request("/oauth2/public-client-prelogin", { json: { client_id: client.client_id } });
	await browser.request("/oauth2/continue", { json: { created: true, oauth_query: query }, label: "continue while signed out" });
	const signedUp = await browser.request("/sign-up/email", { json: { email: "ada@example.com", password, name: "Ada", oauth_query: query } });
	t.status(signedUp, 200);
	await browser.request("/oauth2/continue", { json: { created: true, oauth_query: query } });
	await browser.request("/oauth2/continue", { json: { selected: true, oauth_query: query } });
	await browser.request("/oauth2/continue", { json: { created: true } });
	await browser.request("/oauth2/continue", { json: { created: true, oauth_query: "garbage" } });
});

scenario("oauth-provider", "confirm a logout", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	t.status(await browser.open("/oauth2/end-session"), 200);
	await t.browser().request("/oauth2/end-session/confirm", { form: { action: "confirm" }, label: "confirm without the page" });
	const cancelled = browser.clone();
	await cancelled.request("/oauth2/end-session/confirm", { form: { action: "cancel" } });
	await cancelled.request("/get-session");
	await browser.request("/oauth2/end-session/confirm", { form: { action: "confirm" }, headers: { origin: "https://evil.example.net", "sec-fetch-site": "cross-site" }, label: "cross-site confirmation" });
	await browser.open("/oauth2/end-session");
	await browser.request("/oauth2/end-session/confirm", { form: { action: "confirm" } });
	await browser.request("/get-session");
});

scenario("oauth-provider", "end session", async (t) => {
	const admin = t.browser();
	await t.signUp(admin);
	const browser = t.browser();
	const app = t.browser();
	const client = t.status(await t.call("adminCreateOAuthClient", { headers: admin.session, body: { client_name: "App", redirect_uris: [redirectURI], post_logout_redirect_uris: ["https://client.example.com/bye"], enable_end_session: true, skip_consent: true } }), 201).body;
	const code = await authorize(t, browser, client, { scope: "openid" });
	const { id_token } = t.status(await token(app, client, { grant_type: "authorization_code", code, redirect_uri: redirectURI, code_verifier: verifier }), 200).body;
	const end = (label: string, query: Record<string, string>, who = browser) => who.open(`/oauth2/end-session?${new URLSearchParams(query)}`, { label });
	await end("foreign redirect", { id_token_hint: id_token, post_logout_redirect_uri: "https://evil.example.net" });
	await end("garbage hint", { id_token_hint: "garbage" });
	await end("no hint", {}, browser.clone());
	const reply = await end("valid", { id_token_hint: id_token, post_logout_redirect_uri: "https://client.example.com/bye", state: "s1" });
	t.observe("destination", reply.location);
	await browser.request("/get-session");
	await end("again", { id_token_hint: id_token, post_logout_redirect_uri: "https://client.example.com/bye" });
});

scenario("oauth-provider-strict", "lifetimes, prefixes and reuse", async (t) => {
	const admin = t.browser();
	await t.signUp(admin);
	const browser = t.browser();
	const app = t.browser();
	await app.request("/oauth2/register", { json: { client_name: "x", redirect_uris: [redirectURI] }, headers: machine, label: "registration is off" });
	const client = t.status(await t.call("adminCreateOAuthClient", { headers: admin.session, body: { client_name: "App", redirect_uris: [redirectURI], grant_types: ["authorization_code", "refresh_token"], skip_consent: true, subject_type: "pairwise" } }), 201).body;
	const tokens = t.status(await token(app, client, { grant_type: "authorization_code", code: await authorize(t, browser, client), redirect_uri: redirectURI, code_verifier: verifier }), 200).body;
	t.observe("pairwise subject", decodeJwt(tokens.id_token).sub !== (await t.db.row("user")).id);
	t.check(!(await t.db.rows("oauthRefreshToken")).some((r) => r.token === tokens.refresh_token), "tokens are hashed");
	const first = t.status(await token(app, client, { grant_type: "refresh_token", refresh_token: tokens.refresh_token }), 200).body;
	const repeated = await token(app, client, { grant_type: "refresh_token", refresh_token: tokens.refresh_token }, "repeated within the interval");
	t.observe("same answer", repeated.body.refresh_token === first.refresh_token);
	await t.advance("61s");
	await app.request("/oauth2/userinfo", { headers: { ...machine, authorization: `Bearer ${tokens.access_token}` }, label: "expired access token" });
	await token(app, client, { grant_type: "refresh_token", refresh_token: tokens.refresh_token }, "reuse after the interval");
	await token(app, client, { grant_type: "refresh_token", refresh_token: first.refresh_token }, "the family after reuse");
	const late = await authorize(t, browser, client);
	await t.advance("31s");
	await token(app, client, { grant_type: "authorization_code", code: late, redirect_uri: redirectURI, code_verifier: verifier }, "expired code");
});

scenario("oauth-device", "device grant with a registered client", async (t) => {
	const grant = "urn:ietf:params:oauth:grant-type:device_code";
	const device = t.browser();
	const admin = t.browser();
	await t.signUp(admin, "root@example.com");
	const client = await register(device, { token_endpoint_auth_method: "none", grant_types: [grant, "refresh_token"], redirect_uris: undefined }).catch(() => undefined);
	const known = client ?? t.status(await t.call("adminCreateOAuthClient", { headers: admin.session, body: { client_name: "TV", token_endpoint_auth_method: "none", grant_types: [grant, "refresh_token"], application_type: "native" } }), 201).body;
	const started = t.status(await device.request("/device/code", { form: { client_id: known.client_id, scope: "openid profile offline_access" }, headers: machine }), 200).body;
	const poll = (label: string) => token(device, known, { grant_type: grant, device_code: started.device_code }, label);
	await poll("pending");
	const phone = t.browser();
	await t.signUp(phone);
	await phone.request("/device", { query: { user_code: started.user_code } });
	await decideDevice(t, phone, started.user_code);
	await t.advance("10s");
	await poll("approved");
	await poll("used twice");
	await device.request("/device/code", { form: { client_id: "unknown" }, headers: machine });
});

scenario("mcp", "protected resource metadata", async (t) => {
	const browser = t.browser();
	for (const path of ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource/other", "/.well-known/oauth-authorization-server", "/.well-known/oauth-authorization-server/api/auth", "/.well-known/openid-configuration/api/auth"]) await browser.root(path);
	await browser.root("/.well-known/oauth-protected-resource", { method: "HEAD" });
	await browser.root("/.well-known/oauth-protected-resource", { method: "POST" });
});

scenario("mcp", "tokens are bound to the resource", async (t) => {
	await t.signUp(t.browser());
	const browser = t.browser();
	const app = t.browser();
	const client = await register(app, { token_endpoint_auth_method: "none" });
	const resource = "https://api.example.com/mcp";
	const code = await authorize(t, browser, client, { scope: "openid offline_access tools:call", resource });
	const tokens = t.status(await token(app, client, { grant_type: "authorization_code", code, redirect_uri: redirectURI, code_verifier: verifier, resource }), 200).body;
	t.observe("access token", decodeJwt(tokens.access_token));
	const next = t.status(await token(app, client, { grant_type: "refresh_token", refresh_token: tokens.refresh_token, resource }), 200).body;
	const retried = await token(app, client, { grant_type: "refresh_token", refresh_token: tokens.refresh_token, resource }, "retried refresh");
	t.observe("same answer", retried.body.refresh_token === next.refresh_token);
	await token(app, client, { grant_type: "refresh_token", refresh_token: next.refresh_token, resource: "https://other.example.com" }, "another resource");
});

scenario("mcp", "client id metadata documents", async (t) => {
	await t.signUp(t.browser());
	const url = "https://mcp-client.example.com/client.json";
	const document: Record<string, unknown> = { client_id: url, client_name: "MCP Client", redirect_uris: ["https://mcp-client.example.com/callback"], grant_types: ["authorization_code", "refresh_token"], response_types: ["code"], token_endpoint_auth_method: "none" };
	t.world.on("mcp-client.example.com", ({ url: requested }) => (requested.pathname === "/client.json" ? { json: document, headers: { "cache-control": "max-age=600" } } : requested.pathname === "/liar.json" ? { json: { ...document, client_id: "https://mcp-client.example.com/other.json" } } : undefined));
	const browser = t.browser();
	const params = { redirect_uri: "https://mcp-client.example.com/callback", scope: "openid tools:call", resource: "https://api.example.com/mcp" };
	const code = await authorize(t, browser, { client_id: url }, params);
	t.status(await token(t.browser(), { client_id: url }, { grant_type: "authorization_code", code, redirect_uri: params.redirect_uri, code_verifier: verifier, resource: params.resource }), 200);
	await browser.open(authorizePath({ client_id: url }, { ...params, redirect_uri: "https://evil.example.net/callback" }), { label: "redirect that is not listed" });
	await browser.open(authorizePath({ client_id: "https://mcp-client.example.com/liar.json" }, params), { label: "document with another id" });
	await browser.open(authorizePath({ client_id: "https://mcp-client.example.com/missing.json" }, params), { label: "missing document" });
	await browser.open(authorizePath({ client_id: "http://mcp-client.example.com/client.json" }, params), { label: "http document" });
	await browser.open(authorizePath({ client_id: "https://127.0.0.1/client.json" }, params), { label: "loopback document" });
});
