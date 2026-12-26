import { createLocalJWKSet, jwtVerify } from "jose";
import { Authenticator } from "../src/authenticator.ts";
import type { Browser } from "../src/browser.ts";
import { type Context, password, scenario } from "../src/scenario.ts";
import { social } from "./core-social.ts";

for (const config of ["api-key", "api-key-rules", "jwt", "device-authorization", "passkey"]) {
	scenario(config, "schema", async (t) => {
		t.observe("structure", await t.db.structure());
	});
}

const keys = (browser: Browser) => browser.client.apiKey;

scenario("api-key", "create, use, update, delete", async (t) => {
	const browser = t.browser();
	const { user } = await t.signUp(browser);
	const created = t.data(await keys(browser).create({ name: "ci", prefix: "ci_", expiresIn: 86_400, metadata: { env: "prod" } }));
	t.check(created.key.startsWith("ci_"), "the key is returned once");
	t.check((await t.db.row("apikey")).key !== created.key, "only a hash is stored");
	t.data(await keys(browser).get({ query: { id: created.id } }));
	t.data(await keys(browser).create({}));
	t.data(await keys(browser).list());
	await browser.request("/api-key/list", { query: { limit: "1", sortBy: "createdAt", sortDirection: "asc" } });
	await browser.request("/api-key/list", { query: { limit: "1", offset: "1", sortBy: "createdAt", sortDirection: "asc" } });
	t.data(await keys(browser).update({ keyId: created.id, name: "renamed", enabled: false, metadata: { env: "dev" } }));
	t.status(await t.call("verifyApiKey", { body: { key: created.key } }), 200);
	t.data(await keys(browser).update({ keyId: created.id, enabled: true, expiresIn: null }));
	const valid = t.status(await t.call("verifyApiKey", { body: { key: created.key } }), 200);
	t.check(valid.body.valid === true, "valid");
	await t.call("verifyApiKey", { body: { key: "ci_unknown" } });
	await t.call("verifyApiKey", { body: { key: "" } });
	const machine = t.browser();
	const session = t.status(await machine.request("/get-session", { headers: { "x-api-key": created.key } }), 200);
	t.check(session.body?.user?.id === user.id, "a key acts as a session");
	await machine.request("/get-session", { headers: { "x-api-key": "wrong" } });
	await machine.request("/list-accounts", { headers: { "x-api-key": created.key } });
	const eve = t.browser();
	await t.signUp(eve, "eve@example.com");
	await eve.request("/api-key/get", { query: { id: created.id }, label: "foreign key" });
	await eve.request("/api-key/update", { json: { keyId: created.id, name: "mine" }, label: "update a foreign key" });
	await eve.request("/api-key/delete", { json: { keyId: created.id }, label: "delete a foreign key" });
	t.data(await keys(browser).delete({ keyId: created.id }));
	await browser.request("/api-key/delete", { json: { keyId: created.id }, label: "delete twice" });
	await t.browser().request("/api-key/create", { json: {} });
	await t.browser().request("/api-key/list");
});

scenario("api-key", "validation and server-only options", async (t) => {
	const browser = t.browser();
	const { user } = await t.signUp(browser);
	for (const json of [{ name: "" }, { name: "x".repeat(100) }, { prefix: "with space" }, { prefix: "x".repeat(50) }, { expiresIn: 1 }, { expiresIn: 86_400 * 400 }, { expiresIn: "x" }, { remaining: 5 }, { refillAmount: 5, refillInterval: 1000 }, { rateLimitMax: 5 }, { permissions: { files: ["read"] } }, { metadata: "text" }, { userId: "other" }]) await browser.request("/api-key/create", { json, label: `create ${JSON.stringify(json).slice(0, 60)}` });
	const limited = t.status(await t.call("createApiKey", { body: { userId: user.id, remaining: 2, permissions: { files: ["read", "write"], users: ["list"] } } }), 200);
	const verify = (label: string, body: Record<string, unknown>) => t.call("verifyApiKey", { body: { key: limited.body.key, ...body } }).then((r) => t.observe(label, [r.body.valid, r.body.error?.code, r.body.key?.remaining]));
	await verify("permission it has", { permissions: { files: ["read"] } });
	await verify("permission it lacks", { permissions: { files: ["delete"] } });
	await verify("unknown resource", { permissions: { other: ["x"] } });
	await verify("last use", {});
	await verify("used up", {});
	const refilled = t.status(await t.call("createApiKey", { body: { userId: user.id, remaining: 1, refillAmount: 3, refillInterval: 60_000 } }), 200);
	const use = () => t.call("verifyApiKey", { body: { key: refilled.body.key } }).then((r) => [r.body.valid, r.body.key?.remaining]);
	t.observe("before the refill", [await use(), await use()]);
	await t.advance("61s");
	t.observe("after the refill", [await use(), await use()]);
	await t.call("createApiKey", { body: { userId: user.id, refillAmount: 3 } });
	const expiring = t.status(await t.call("createApiKey", { body: { userId: user.id, expiresIn: 86_400 } }), 200);
	await t.advance("25h");
	const expired = await t.call("verifyApiKey", { body: { key: expiring.body.key } });
	t.check(expired.body.valid === false, "expired");
	await t.call("deleteAllExpiredApiKeys");
	await t.call("createApiKey", { body: {} });
	await t.call("updateApiKey", { body: { userId: user.id, keyId: limited.body.id, remaining: 10, permissions: null, rateLimitMax: 3 } });
	t.data(await keys(browser).list());
});

scenario("api-key-rules", "several configurations", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	for (const json of [{}, { name: "ab" }, { name: "x".repeat(13) }, { name: "valid", prefix: "x" }, { name: "valid", prefix: "toolong_" }, { name: "valid", expiresIn: 86_400 * 31 }, { name: "valid", configId: "nope" }]) await browser.request("/api-key/create", { json, label: `create ${JSON.stringify(json)}` });
	const created = t.data(await keys(browser).create({ name: "valid" }));
	t.check(created.key.startsWith("app_") && created.key.length === 44, "configured prefix and length");
	for (let i = 0; i < 3; i++) await t.call("verifyApiKey", { body: { key: created.key } });
	await t.advance("61s");
	await t.call("verifyApiKey", { body: { key: created.key, permissions: { files: ["read"] } } });
	await t.browser().request("/get-session", { headers: { "x-app-key": created.key } });
	const organization = t.data(await browser.client.organization.create({ name: "Acme", slug: "acme" }));
	const teamKey = t.data(await keys(browser).create({ configId: "team", organizationId: organization.id, name: "shared" }));
	t.check((await t.db.row("apikey", { configId: "team" })).key === teamKey.key, "stored in clear");
	t.data(await keys(browser).list({ query: { organizationId: organization.id } }));
	await t.call("verifyApiKey", { body: { configId: "team", key: teamKey.key } });
	await t.call("verifyApiKey", { body: { key: teamKey.key } });
	const eve = t.browser();
	await t.signUp(eve, "eve@example.com");
	await eve.request("/api-key/list", { query: { organizationId: organization.id }, label: "keys of a foreign organization" });
	await eve.request("/api-key/create", { json: { configId: "team", organizationId: organization.id }, label: "key for a foreign organization" });
	await browser.request("/api-key/create", { json: { configId: "team" }, label: "no organization" });
	t.data(await keys(browser).delete({ configId: "team", keyId: teamKey.id }));
});

for (const config of ["bearer", "bearer-signed"]) {
	scenario(config, "authorization header", async (t) => {
		const browser = t.browser();
		const reply = t.status(await browser.request("/sign-up/email", { json: { email: "ada@example.com", password, name: "Ada" } }), 200);
		const signed = reply.headers.get("set-auth-token")!;
		t.check(signed, "the token is in a header");
		const get = (label: string, authorization: string, path = "/get-session") => t.browser().request(path, { headers: { authorization }, label });
		await get("signed token", `Bearer ${signed}`);
		await get("decoded token", `Bearer ${decodeURIComponent(signed)}`);
		await get("plain token", `Bearer ${reply.body.token}`);
		await get("lower case scheme", `bearer ${signed}`);
		await get("no scheme", signed);
		await get("basic", `Basic ${Buffer.from("a:b").toString("base64")}`);
		await get("wrong signature", `Bearer ${reply.body.token}.${"A".repeat(43)}=`);
		await get("unknown", "Bearer unknown");
		await get("empty", "Bearer ");
		await get("list sessions", `Bearer ${signed}`, "/list-sessions");
		const update = await t.browser().request("/update-user", { json: { name: "Countess" }, headers: { authorization: `Bearer ${signed}`, origin: null, "sec-fetch-site": null, "sec-fetch-mode": null, "sec-fetch-dest": null }, label: "update without a browser" });
		t.check(update.status === 200, "no origin needed without cookies");
		await t.browser().request("/get-session", { headers: { authorization: `Bearer ${signed}`, cookie: "better-auth.session_token=x.y" }, label: "header next to a bad cookie" });
		await t.browser().request("/sign-out", { json: {}, headers: { authorization: `Bearer ${signed}` } });
		await get("after sign-out", `Bearer ${signed}`);
	});
}

async function verifyToken(jwks: any, token: string, options = {}) {
	const { payload, protectedHeader } = await jwtVerify(token, createLocalJWKSet(jwks), options);
	return { payload, header: protectedHeader };
}

scenario("jwt", "tokens and key set", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const session = t.status(await browser.request("/get-session"), 200);
	const fromHeader = session.headers.get("set-auth-jwt")!;
	t.check(fromHeader, "the session endpoint returns a token");
	const { token } = t.data(await browser.client.token());
	const jwks = t.status(await browser.request("/jwks"), 200).body;
	t.check(jwks.keys.length === 1 && jwks.keys[0].d === undefined, "one public key");
	const now = new Date(t.now());
	t.observe("claims", await verifyToken(jwks, token, { issuer: t.baseURL, audience: t.baseURL, currentDate: now }));
	await verifyToken(jwks, fromHeader, { currentDate: now });
	await t.browser().request("/token");
	const signed = t.status(await t.call("signJWT", { body: { payload: { sub: "service", custom: { a: 1 } } } }), 200);
	t.observe("signed by the server", await verifyToken(jwks, signed.body.token, { currentDate: now }));
	await t.call("verifyJWT", { body: { token } });
	await t.call("verifyJWT", { body: { token: `${token.slice(0, -4)}AAAA` } });
	await t.call("verifyJWT", { body: { token: "garbage" } });
	await t.call("verifyJWT", { body: { token, issuer: "https://other.example.com" } });
	await t.advance("16m");
	await t.call("verifyJWT", { body: { token } });
	const row = await t.db.row("jwks");
	t.check(!row.privateKey.includes('"d"'), "the private key is encrypted");
});

scenario("jwt-options", "algorithm, claims and rotation", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const session = t.status(await browser.request("/get-session"), 200);
	t.check(!session.headers.get("set-auth-jwt"), "no header");
	const { token } = t.data(await browser.client.token());
	const path = "/.well-known/jwks.json";
	const jwks = t.status(await browser.request(path), 200).body;
	t.observe("claims", await verifyToken(jwks, token, { issuer: "https://issuer.example.com", audience: "https://api.example.com", currentDate: new Date(t.now()) }));
	t.status(await browser.request("/jwks"), 404);
	await t.advance("61m");
	const next = t.data(await browser.client.token()).token;
	const rotated = t.status(await browser.request(path), 200).body;
	t.check(rotated.keys.length === 2, "the old key stays for a while");
	await verifyToken(rotated, next, { currentDate: new Date(t.now()) });
	await t.advance("31m");
	t.check((await browser.request(path)).body.keys.length === 1, "then it is dropped");
});

scenario("multi-session", "switch between accounts", async (t) => {
	const browser = t.browser();
	const ada = await t.signUp(browser);
	const bob = await t.signUp(browser, "bob@example.com", "Bob");
	const sessions = t.data(await browser.client.multiSession.listDeviceSessions());
	t.check(sessions.length === 2, "two accounts");
	t.data(await browser.client.multiSession.setActive({ sessionToken: ada.token }));
	t.check(t.data(await browser.client.getSession()).user.id === ada.user.id, "switched");
	await browser.request("/multi-session/set-active", { json: { sessionToken: "unknown" } });
	await t.browser().request("/multi-session/set-active", { json: { sessionToken: bob.token }, label: "token of another device" });
	await t.signUp(browser, "carol@example.com", "Carol"); // One more than allowed.
	t.data(await browser.client.multiSession.listDeviceSessions());
	t.data(await browser.client.signIn.email({ email: "ada@example.com", password })); // Same user again.
	t.data(await browser.client.multiSession.listDeviceSessions());
	t.data(await browser.client.multiSession.revoke({ sessionToken: t.data(await browser.client.getSession()).session.token }));
	t.data(await browser.client.getSession());
	await browser.request("/multi-session/revoke", { json: { sessionToken: "unknown" } });
	await browser.request("/multi-session/revoke", { json: {} });
	t.data(await browser.client.signOut());
	t.observe("cookies after sign-out", browser.jar.size);
	await t.browser().request("/multi-session/list-device-sessions");
});

scenario("one-time-token", "hand a session to another browser", async (t) => {
	const browser = t.browser();
	const { user } = await t.signUp(browser);
	const { token } = t.data(await browser.client.oneTimeToken.generate());
	const other = t.browser();
	const result = t.data(await other.client.oneTimeToken.verify({ token }));
	t.check(result.user.id === user.id, "the same user");
	t.data(await other.client.getSession());
	await t.browser().request("/one-time-token/verify", { json: { token }, label: "used twice" });
	await t.browser().request("/one-time-token/verify", { json: { token: "unknown" } });
	await t.browser().request("/one-time-token/verify", { json: {} });
	await t.browser().request("/one-time-token/generate");
	const late = t.data(await browser.client.oneTimeToken.generate()).token;
	await t.advance("4m");
	await t.browser().request("/one-time-token/verify", { json: { token: late }, label: "expired" });
	const orphan = t.data(await browser.client.oneTimeToken.generate()).token;
	t.data(await browser.client.signOut());
	await t.browser().request("/one-time-token/verify", { json: { token: orphan }, label: "session is gone" });
});

scenario("one-time-token-variants", "server only, hashed, header", async (t) => {
	const browser = t.browser();
	const reply = t.status(await browser.request("/sign-up/email", { json: { email: "ada@example.com", password, name: "Ada" } }), 200);
	const token = reply.headers.get("set-ott")!;
	t.check(token, "a token for new sessions");
	t.check(!(await t.db.rows("verification")).some((v) => v.identifier.includes(token)), "hashed");
	await browser.request("/one-time-token/generate");
	t.status(await t.browser().request("/one-time-token/verify", { json: { token } }), 200);
	await t.call("generateOneTimeToken", { headers: { cookie: `better-auth.session_token=${browser.cookie("better-auth.session_token")}` } });
});

scenario("device-authorization", "approve on another device", async (t) => {
	const device = t.browser();
	const grant = "urn:ietf:params:oauth:grant-type:device_code";
	const code = t.data(await device.client.device.code({ client_id: "tv", scope: "openid profile" }));
	const poll = (label: string, change: Record<string, unknown> = {}) => device.request("/device/token", { json: { grant_type: grant, device_code: code.device_code, client_id: "tv", ...change }, label });
	await poll("pending");
	await poll("too fast");
	await t.advance("10s");
	await poll("other client", { client_id: "radio" });
	await poll("other grant", { grant_type: "password" });
	await poll("unknown code", { device_code: "unknown" });
	const phone = t.browser();
	await phone.request("/device", { query: { user_code: code.user_code }, label: "signed out" });
	await t.signUp(phone);
	await phone.request("/device", { query: { user_code: code.user_code.toLowerCase() }, label: "look up in lower case" });
	await phone.request("/device", { query: { user_code: "NOPE" } });
	await t.browser().request("/device/approve", { json: { userCode: code.user_code } });
	t.data(await phone.client.device.approve({ userCode: code.user_code }));
	await phone.request("/device/approve", { json: { userCode: code.user_code }, label: "approve twice" });
	await t.advance("10s");
	const token = t.status(await poll("approved"), 200);
	t.check(token.body.access_token, "a session");
	await t.browser().request("/get-session", { headers: { authorization: `Bearer ${token.body.access_token}` }, label: "session of the device" });
	await poll("used twice");
});

scenario("device-authorization", "deny, expiry and validation", async (t) => {
	const device = t.browser();
	const grant = "urn:ietf:params:oauth:grant-type:device_code";
	const phone = t.browser();
	await t.signUp(phone);
	const first = t.data(await device.client.device.code({ client_id: "tv" }));
	await phone.request("/device", { query: { user_code: first.user_code } });
	t.data(await phone.client.device.deny({ userCode: first.user_code }));
	await device.request("/device/token", { json: { grant_type: grant, device_code: first.device_code, client_id: "tv" }, label: "denied" });
	const second = t.data(await device.client.device.code({ client_id: "tv" }));
	await phone.request("/device", { query: { user_code: second.user_code }, label: "claimed" });
	const other = t.browser();
	await t.signUp(other, "eve@example.com");
	await other.request("/device/approve", { json: { userCode: second.user_code }, label: "approve what somebody else looked up" });
	await t.advance("6m");
	await phone.request("/device", { query: { user_code: second.user_code }, label: "expired" });
	await phone.request("/device/approve", { json: { userCode: second.user_code }, label: "approve expired" });
	await device.request("/device/token", { json: { grant_type: grant, device_code: second.device_code, client_id: "tv" }, label: "expired token" });
	await device.request("/device/code", { json: { client_id: "blocked" } });
	await device.request("/device/code", { json: {} });
	await device.request("/device/code", { form: { client_id: "tv" } });
	await device.request("/device/token", { json: {} });
	await device.request("/device/token", { form: { grant_type: grant, device_code: "x", client_id: "tv" } });
});

scenario("device-authorization", "polls that come too soon", async (t) => {
	const device = t.browser();
	const code = t.data(await device.client.device.code({ client_id: "tv" }));
	const poll = (label: string) => device.request("/device/token", { json: { grant_type: "urn:ietf:params:oauth:grant-type:device_code", device_code: code.device_code, client_id: "tv" }, label });
	await poll("pending");
	await t.advance("1s");
	await poll("too fast");
	await t.advance("1s");
	await poll("the wait did not start again");
	await t.advance("297s");
	await poll("just before the end");
	await t.advance("1s");
	await poll("expired, which counts more than too fast");
	await poll("gone");
});

const passkeyRequest = async (t: Context, browser: Browser, path: string) => t.status(await browser.request(path), 200).body;

scenario("passkey", "register and sign in", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const device = new Authenticator();
	const options = await passkeyRequest(t, browser, "/passkey/generate-register-options?name=laptop");
	const saved = t.status(await browser.request("/passkey/verify-registration", { json: { response: device.create(options), name: "laptop" } }), 200).body;
	t.data({ data: (await browser.request("/passkey/list-user-passkeys")).body, error: null });
	await browser.request("/passkey/generate-register-options?authenticatorAttachment=cross-platform", { label: "options exclude known passkeys" });

	const other = t.browser();
	const challenge = await passkeyRequest(t, other, "/passkey/generate-authenticate-options");
	const answer = device.get(challenge);
	t.status(await other.request("/passkey/verify-authentication", { json: { response: answer } }), 200);
	t.check(t.data(await other.client.getSession()).user.email === "ada@example.com", "signed in");
	await other.request("/passkey/verify-authentication", { json: { response: answer }, label: "replayed" });
	await browser.request("/passkey/generate-authenticate-options", { label: "options while signed in" });

	t.status(await browser.request("/passkey/update-passkey", { json: { id: saved.id, name: "work laptop" } }), 200);
	const eve = t.browser();
	await t.signUp(eve, "eve@example.com");
	await eve.request("/passkey/update-passkey", { json: { id: saved.id, name: "mine" }, label: "update a foreign passkey" });
	await eve.request("/passkey/delete-passkey", { json: { id: saved.id }, label: "delete a foreign passkey" });
	t.status(await browser.request("/passkey/delete-passkey", { json: { id: saved.id } }), 200);
	await browser.request("/passkey/delete-passkey", { json: { id: saved.id }, label: "delete twice" });
	const gone = t.browser();
	await gone.request("/passkey/verify-authentication", { json: { response: device.get(await passkeyRequest(t, gone, "/passkey/generate-authenticate-options")) }, label: "deleted passkey" });
	for (const path of ["/passkey/generate-register-options", "/passkey/list-user-passkeys"]) await t.browser().request(path);
});

scenario("passkey", "rejected ceremonies", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const device = new Authenticator();
	const register = async (label: string, behavior: Parameters<Authenticator["create"]>[1]) => browser.request("/passkey/verify-registration", { json: { response: device.create(await passkeyRequest(t, browser, "/passkey/generate-register-options"), behavior) }, label: `register: ${label}` });
	await register("other origin", { origin: "https://evil.example.net" });
	await register("other relying party", { rpId: "evil.example.net" });
	await register("other challenge", { challenge: "AAAA" });
	await register("other type", { type: "webauthn.get" });
	await register("no user verification", { userVerified: false });
	await browser.request("/passkey/verify-registration", { json: { response: {} } });
	await browser.request("/passkey/verify-registration", { json: {} });
	t.status(await register("valid", {}), 200);
	const signIn = async (label: string, behavior: Parameters<Authenticator["get"]>[1]) => {
		const other = t.browser();
		return other.request("/passkey/verify-authentication", { json: { response: device.get(await passkeyRequest(t, other, "/passkey/generate-authenticate-options"), behavior) }, label: `sign in: ${label}` });
	};
	await signIn("other origin", { origin: "https://evil.example.net" });
	await signIn("other relying party", { rpId: "evil.example.net" });
	await signIn("other challenge", { challenge: "AAAA" });
	await signIn("bad signature", { corruptSignature: true });
	t.status(await signIn("valid", { counter: 10 }), 200);
	await signIn("counter goes back", { counter: 5 });
	const other = t.browser();
	const options = await passkeyRequest(t, other, "/passkey/generate-authenticate-options");
	await t.browser().request("/passkey/verify-authentication", { json: { response: device.get(options, { counter: 20 }) }, label: "sign in: no challenge cookie" });
	await t.advance("6m");
	await other.request("/passkey/verify-authentication", { json: { response: device.get(options, { counter: 21 }) }, label: "sign in: expired challenge" });
});

scenario("passkey-first", "register without a session", async (t) => {
	const browser = t.browser();
	const device = new Authenticator("first");
	const options = await passkeyRequest(t, browser, "/passkey/generate-register-options?context=ada");
	t.observe("options", options);
	await browser.request("/passkey/verify-registration", { json: { response: device.create(options), createSession: true } });
	await browser.request("/get-session");
	await browser.request("/passkey/generate-register-options", { label: "without context" });
});

scenario("generic-oauth", "discovery and manual endpoints", async (t) => {
	for (const provider of ["discovered", "manual", "mapped", "closed"]) {
		const browser = t.browser();
		const idp = provider === "mapped" ? t.world.otherIdp : t.world.idp;
		const { url } = t.data(await browser.client.signIn.social({ provider, callbackURL: "/dashboard", newUserCallbackURL: "/welcome", errorCallbackURL: "/failed", scopes: ["extra"] }));
		t.observe(`authorization URL of ${provider}`, url);
		await browser.open(idp.approve(url));
		const session = t.data(await browser.client.getSession());
		if (!session) continue;
		const [account] = t.data(await browser.client.listAccounts());
		await browser.request("/refresh-token", { json: { accountId: account.id } });
		await browser.request("/account-info", { query: { accountId: account.id } });
	}
	await t.browser().request("/sign-in/social", { json: { provider: "unknown" } });
});

scenario("generic-oauth", "failures", async (t) => {
	const start = async (provider: string) => {
		const browser = t.browser();
		const { url } = t.data(await browser.client.signIn.social({ provider, callbackURL: "/dashboard", errorCallbackURL: "/failed" }));
		return { browser, url: url as string };
	};
	{
		const { browser, url } = await start("manual");
		await browser.open(t.world.idp.deny(url, "server_error", "Try later"));
	}
	{
		const { browser, url } = await start("manual");
		t.world.idp.fail.set("userinfo", { status: 500, body: {} });
		await browser.open(t.world.idp.approve(url));
		t.world.idp.fail.clear();
	}
	{
		const { browser, url } = await start("discovered");
		t.world.idp.claims = { sub: "1", name: "No Email" };
		await browser.open(t.world.idp.approve(url));
	}
	{
		const { browser, url } = await start("discovered");
		t.world.idp.claims = { sub: "1", email: "a@example.com" };
		t.world.idp.idTokenClaims = { aud: "somebody-else" };
		await browser.open(t.world.idp.approve(url));
		t.world.idp.idTokenClaims = { nonce: "wrong" };
		const second = await start("discovered");
		await second.browser.open(t.world.idp.approve(second.url));
		t.world.idp.idTokenClaims = {};
	}
	{
		const { browser, url } = await start("manual");
		await browser.open(t.world.idp.approve(url, { iss: "https://evil.example.net" }), { label: "wrong issuer" });
	}
});

scenario("generic-oauth", "sign out at the provider", async (t) => {
	const browser = t.browser();
	const { url } = t.data(await browser.client.signIn.social({ provider: "logout", callbackURL: "/dashboard" }));
	await browser.open(t.world.otherIdp.approve(url));
	const reply = await browser.request("/sign-out", { json: { callbackURL: "/bye", state: "s1" } });
	t.check(reply.body.url?.startsWith("https://other-idp.example.com/logout"), "a logout URL");
	const second = t.browser();
	const again = t.data(await second.client.signIn.social({ provider: "logout", callbackURL: "/dashboard" }));
	await second.open(t.world.otherIdp.approve(again.url));
	await second.request("/sign-out", { json: { disableRedirect: true } });
});

scenario("oauth-proxy", "a preview signs in through production", async (t) => {
	const browser = t.browser();
	const { url } = t.data(await browser.client.signIn.social({ provider: "google", callbackURL: "/dashboard", errorCallbackURL: "/failed" }));
	const authorization = new URL(url);
	t.observe("redirect_uri", authorization.searchParams.get("redirect_uri"));
	// Production is the same server behind another host.
	const callback = new URL(t.world.idp.approve(url));
	const production = t.browser();
	const handoff = await production.request(`http://localhost:3000${callback.pathname}${callback.search}`, { headers: { host: "auth.example.com", "x-forwarded-proto": "https" }, label: "callback on production" });
	t.status(handoff, 302);
	const back = new URL(handoff.location!);
	t.check(back.origin === "http://localhost:3000", "back to the preview");
	const done = await browser.open(back.toString(), { label: "profile on the preview" });
	t.observe("destination", done.location);
	t.data(await browser.client.getSession());
	const older = t.browser();
	const second = t.data(await older.client.signIn.social({ provider: "google", callbackURL: "/dashboard" })).url;
	const again = new URL(t.world.idp.approve(second));
	const legacy = new URL((await production.request(`http://localhost:3000${again.pathname}${again.search}`, { headers: { host: "auth.example.com", "x-forwarded-proto": "https" }, label: "second callback on production" })).location!);
	legacy.pathname = "/api/auth/oauth-proxy-callback";
	await older.open(legacy.toString(), { label: "older callback path" });
	await browser.open(back.toString(), { label: "replayed" });
	await browser.open(`${back.origin}${back.pathname}?callbackURL=%2Fx&profile=garbage`, { label: "garbage" });
	await browser.open("/oauth-proxy-callback?callbackURL=https%3A%2F%2Fevil.example.net", { label: "foreign callback" });
});

scenario("oauth-popup", "start in a popup", async (t) => {
	const popup = t.browser();
	const started = await popup.open("/oauth-popup/start?provider=google&popupOrigin=https%3A%2F%2Fapp.example.com&popupNonce=n1&callbackURL=%2Fdone");
	t.status(started, 302);
	await popup.open(t.world.idp.approve(started.location!));
	t.data(await popup.client.getSession());
	const denied = t.browser();
	const second = await denied.open("/oauth-popup/start?provider=google&popupOrigin=https%3A%2F%2Fapp.example.com");
	await denied.open(t.world.idp.deny(second.location!));
	for (const query of ["provider=google", "provider=google&popupOrigin=https%3A%2F%2Fevil.example.net", "provider=unknown&popupOrigin=https%3A%2F%2Fapp.example.com", "popupOrigin=https%3A%2F%2Fapp.example.com"]) await t.browser().open(`/oauth-popup/start?${query}`, { label: `start ${query}` });
});

scenario("custom-session", "a reshaped session", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const reply = t.status(await browser.request("/get-session"), 200);
	t.check(reply.body.extra.roles.length === 2, "extra members");
	await browser.request("/get-session?disableCookieCache=true");
	t.data(await browser.client.multiSession.listDeviceSessions());
	await t.browser().request("/get-session");
	t.data(await browser.client.updateUser({ name: "Countess" }));
	await browser.request("/get-session");
});

for (const [config, reference] of [["open-api", "/reference"], ["open-api-plugins", "/docs"]] as const) {
	scenario(config, "document and reference page", async (t) => {
		const browser = t.browser();
		const document = t.status(await browser.request("/open-api/generate-schema"), 200);
		t.check(document.body.openapi, "a document");
		const page = t.status(await browser.open(reference), 200);
		t.check(page.headers.get("content-type")?.includes("text/html"), "a page");
	});
}

scenario("expo", "authorization proxy and origin header", async (t) => {
	const browser = t.browser();
	const { url } = t.data(await browser.client.signIn.social({ provider: "google", callbackURL: "myapp://home" }));
	const reply = await t.browser().open(`/expo-authorization-proxy?authorizationURL=${encodeURIComponent(url)}`);
	t.check(reply.location === url, "sent on to the provider");
	await t.browser().open(`/expo-authorization-proxy?authorizationURL=${encodeURIComponent(url)}&oauthState=abc`);
	const done = await browser.open(t.world.idp.approve(url));
	t.check(done.location?.startsWith("myapp://home"), "back in the app");
	await t.browser().open("/expo-authorization-proxy");
	await t.browser().open("/expo-authorization-proxy?authorizationURL=javascript%3Aalert(1)");
	await browser.request("/update-user", { json: { name: "Mobile" }, headers: { origin: null, "expo-origin": "myapp://" }, label: "expo-origin" });
	await browser.request("/update-user", { json: { name: "Mobile" }, headers: { origin: null, "expo-origin": "evil://" }, label: "foreign expo-origin" });
});

scenario("electron", "hand the session to the desktop app", async (t) => {
	const browser = t.browser();
	const verifier = "verifier-verifier-verifier-verifier-verifier-01";
	const { createHash } = await import("node:crypto");
	const challenge = createHash("sha256").update(verifier).digest("base64url");
	const query = { client_id: "desktop", code_challenge: challenge, state: "app-state" };
	const reply = await browser.request("/sign-up/email", { json: { email: "ada@example.com", password, name: "Ada" }, query });
	t.status(reply, 200);
	const code = reply.body.electron_authorization_code;
	const app = t.browser();
	await app.request("/electron/token", { json: { token: code ?? "none", state: "app-state", code_verifier: "wrong" }, label: "wrong verifier" });
	const second = await browser.request("/electron/transfer-user", { json: {}, query, label: "transfer" });
	const token = second.body?.electron_authorization_code ?? "none";
	await app.request("/electron/token", { json: { token, state: "app-state", code_verifier: verifier }, label: "exchange" });
	await app.request("/get-session");
	await app.request("/electron/token", { json: { token, state: "app-state", code_verifier: verifier }, label: "used twice" });
	await app.request("/electron/token", { json: {} });
	const init = await browser.open(`/electron/init-oauth-proxy?provider=google&state=s&code_challenge=${challenge}`);
	t.observe("proxy redirect", init.location);
	await social(t, t.browser(), "google");
});
