import { createHash, createPrivateKey, generateKeyPairSync, randomUUID } from "node:crypto";
import { calculateJwkThumbprint, decodeJwt, decodeProtectedHeader, exportJWK, SignJWT } from "jose";
import type { Browser, Reply } from "../src/browser.ts";
import { type Context, password, scenario } from "../src/scenario.ts";

const redirectURI = "https://client.example.com/callback";
const verifier = "verifier-0123456789-0123456789-0123456789-abc";
const challenge = createHash("sha256").update(verifier).digest("base64url");
const machine = { origin: null, "sec-fetch-site": null, "sec-fetch-mode": null, "sec-fetch-dest": null };
type Params = Record<string, string | string[] | undefined>;

const basic = (client: any) => ({ ...machine, authorization: `Basic ${Buffer.from(`${client.client_id}:${client.client_secret}`).toString("base64")}` });

for (const config of ["oauth-par", "oauth-par-required", "oauth-consent", "oauth-frontchannel"]) {
	scenario(config, "discovery documents", async (t) => {
		const browser = t.browser();
		await browser.request("/.well-known/openid-configuration");
		await browser.request("/.well-known/oauth-authorization-server");
	});
}

async function register(browser: Browser, metadata: Record<string, unknown> = {}): Promise<any> {
	const reply = await browser.request("/oauth2/register", { json: { client_name: "Test Client", redirect_uris: [redirectURI], ...metadata }, headers: machine });
	if (reply.status >= 400) throw new Error(`registration failed: ${reply.text}`);
	return reply.body;
}

const publicClient = (browser: Browser, metadata: Record<string, unknown> = {}) => register(browser, { token_endpoint_auth_method: "none", ...metadata });

function parameters(client: any, change: Params = {}): [string, string][] {
	const all: Params = { response_type: "code", client_id: client.client_id, redirect_uri: redirectURI, scope: "openid", state: "client-state", code_challenge: challenge, code_challenge_method: "S256", ...change };
	return Object.entries(all).flatMap(([name, v]) => (v === undefined ? [] : [v].flat().map((v) => [name, v] as [string, string])));
}
const authorizePath = (client: any, change: Params = {}) => `/oauth2/authorize?${new URLSearchParams(parameters(client, change))}`;
const pageQuery = (location: string) => new URL(location, "http://localhost:3000").search.slice(1);
const parameter = (location: string | null, name: string) => new URL(location ?? "", "http://localhost:3000").searchParams.get(name) ?? undefined;

const push = (browser: Browser, client: any, change: Params = {}, { label, headers }: { label?: string; headers?: Record<string, string> } = {}) =>
	browser.request("/oauth2/par", { form: parameters(client, change) as any, headers: { ...(client.client_secret ? basic(client) : machine), ...headers }, label });

const visit = (browser: Browser, client: any, requestURI: string, extra: Record<string, string> = {}, label?: string) =>
	browser.open(`/oauth2/authorize?${new URLSearchParams({ client_id: client.client_id, request_uri: requestURI, ...extra })}`, { label });

const signIn = (browser: Browser, location: string, email = "ada@example.com") => browser.request("/sign-in/email", { json: { email, password, oauth_query: pageQuery(location) } });

const answer = (browser: Browser, location: string, body: Record<string, unknown> = {}, label?: string) =>
	browser.request("/oauth2/consent", { json: { accept: true, oauth_query: pageQuery(location), ...body }, label });

const exchange = (browser: Browser, client: any, code: string | undefined, headers: Record<string, string> = {}, change: Record<string, string> = {}) =>
	browser.request("/oauth2/token", {
		form: { grant_type: "authorization_code", code: code ?? "", redirect_uri: redirectURI, code_verifier: verifier, ...(client.client_secret ? {} : { client_id: client.client_id }), ...change },
		headers: { ...(client.client_secret ? basic(client) : machine), ...headers },
	});

/** Opens a request for a user who is signed in, and accepts the consent if asked. */
async function authorize(t: Context, browser: Browser, client: any, change: Params = {}, body: Record<string, unknown> = {}): Promise<string> {
	let { location } = await browser.open(authorizePath(client, change));
	if (location?.includes("/consent?")) location = t.status(await answer(browser, location, body), 200).body.url;
	const code = parameter(location, "code");
	t.check(code, `a code, got ${location}`);
	return code!;
}

async function proofKey() {
	const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
	const jwk = await exportJWK(publicKey);
	return {
		thumbprint: await calculateJwkThumbprint(jwk),
		proof: (t: Context, url: string) =>
			new SignJWT({ htm: "POST", htu: `${t.baseURL}${t.basePath}${url}`, jti: randomUUID(), iat: Math.floor(t.now() / 1000) }).setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk }).sign(createPrivateKey(privateKey.export({ format: "pem", type: "pkcs8" }) as string)),
	};
}

scenario("oauth-par", "push and use a request", async (t) => {
	await t.signUp(t.browser());
	const [app, browser] = [t.browser(), t.browser()];
	const client = await register(app);
	const { request_uri } = t.status(await push(app, client, { scope: "openid profile", custom: "kept" }), 201).body;
	// Nothing but the client id counts from the URL.
	let page = t.status(await visit(browser, client, request_uri, { state: "tampered", scope: "openid email" }), 302);
	page = t.status(await visit(browser, client, request_uri, {}, "reload"), 302);
	const consent = t.status(await signIn(browser, page.location!), 200).body.url;
	const done = t.status(await answer(browser, consent), 200).body.url;
	const tokens = t.status(await exchange(app, client, parameter(done, "code")), 200).body;
	t.observe("id token", decodeJwt(tokens.id_token));
	await visit(browser, client, request_uri, {}, "used");
	t.observe("continued twice", (await answer(browser, consent, {}, "continued twice")).body);
	const [first, second] = [t.status(await push(app, client), 201).body, t.status(await push(app, client, { prompt: "none" }), 201).body];
	await visit(browser, await register(app), first.request_uri, {}, "other client");
	await visit(browser, client, first.request_uri, {}, "after the other client");
	await visit(browser, client, second.request_uri, {}, "without interaction");
	await visit(browser, client, "urn:ietf:params:oauth:request_uri:unknown");
	await visit(browser, client, "urn:app:hosted", {}, "hosted by the application");
	await visit(browser, client, "urn:app:other", {}, "unknown to the application");
	await browser.open(`/oauth2/authorize?request_uri=${encodeURIComponent(second.request_uri)}`, { label: "no client" });
	await browser.open(authorizePath(client, { request_uri: second.request_uri, request: "x" }), { label: "request and request_uri" });
	t.observe("values", (await t.db.rows("verification")).map((row) => row.identifier.replace(/(^|:)[^:]{43}$/, "$1HASH")).sort());
});

scenario("oauth-par", "lifetimes of a pushed request", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const client = await register(app);
	const late = t.status(await push(app, client), 201).body.request_uri;
	const loaded = t.status(await push(app, client), 201).body.request_uri;
	const page = t.status(await visit(t.browser(), client, loaded), 302).location!;
	await t.advance("91s");
	await visit(browser, client, late, {}, "never used");
	t.status(await signIn(t.browser(), page), 200);
	await t.advance("9m");
	await visit(browser, client, loaded, {}, "after the pages");
});

scenario("oauth-par", "refused pushes", async (t) => {
	const admin = t.browser();
	await t.signUp(admin);
	const app = t.browser();
	const client = await register(app);
	const open = await publicClient(app);
	const machineOnly = t.status(await t.call("adminCreateOAuthClient", { headers: admin.session, body: { grant_types: ["client_credentials"] } }), 201).body;
	for (const [label, who, change, headers] of [
		["wrong secret", { ...client, client_secret: "wrong" }],
		["no secret", { client_id: client.client_id }],
		["client_id of others", client, { client_id: open.client_id }],
		["unknown client", { client_id: "unknown" }],
		["no client", { client_id: undefined }],
		["request_uri", client, { request_uri: "urn:x" }],
		["request object", client, { request: "x.y.z" }],
		["foreign redirect", client, { redirect_uri: "https://evil.example.net/callback" }],
		["no redirect", client, { redirect_uri: undefined }],
		["scope", client, { scope: "openid admin" }],
		["response type", client, { response_type: "token" }],
		["no response type", client, { response_type: undefined }],
		["no challenge", client, { code_challenge: undefined }],
		["state twice", client, { state: ["a", "b"] }],
		["empty state and nonce", client, { state: ["", "a"], nonce: "" }],
		["resource twice", client, { resource: ["https://a.example.com", "https://b.example.com"] }],
		["malformed resource", client, { resource: "/api" }],
		["essential acr", client, { claims: JSON.stringify({ id_token: { acr: { essential: true, value: "highest" } } }) }],
		["claims without openid", client, { scope: "profile", claims: "{}" }],
		["prompts", client, { prompt: "none login" }],
		["client without the grant", machineOnly],
		["public client", open],
		["two methods", client, { client_secret: client.client_secret }],
	] as [string, any, Params?, Record<string, string>?][]) await push(app, who, change, { label, headers });
	await app.request("/oauth2/par", { json: Object.fromEntries(parameters(open)), headers: machine, label: "json" });
	await app.request("/oauth2/par", { method: "POST", headers: machine, label: "nothing" });
	await app.request("/oauth2/par", { label: "GET" });
});

scenario("oauth-par", "keys of a pushed request", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const client = await publicClient(app);
	const [key, other] = [await proofKey(), await proofKey()];
	const pushed = t.status(await push(app, client, {}, { headers: { dpop: await key.proof(t, "/oauth2/par") } }), 201).body.request_uri;
	const consent = t.status(await visit(browser, client, pushed), 302).location!;
	const code = parameter(t.status(await answer(browser, consent), 200).body.url, "code");
	await exchange(app, client, code);
	await exchange(app, client, code, { dpop: await other.proof(t, "/oauth2/token") });
	t.status(await exchange(app, client, code, { dpop: await key.proof(t, "/oauth2/token") }), 200);
	await push(app, client, { dpop_jkt: other.thumbprint }, { label: "other key", headers: { dpop: await key.proof(t, "/oauth2/par") } });
	await push(app, client, {}, { label: "proof for another endpoint", headers: { dpop: await key.proof(t, "/oauth2/token") } });
	await push(app, client, { dpop_jkt: key.thumbprint }, { label: "without a proof" });
});

scenario("oauth-par", "policy and authentication context", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const bob = t.browser();
	await t.signUp(bob, "bob@example.com");
	const app = t.browser();
	const client = await publicClient(app);
	await browser.open(authorizePath(client, { policy: "refuse", client_secret: "x", response_mode: "fragment" }));
	await browser.open(authorizePath(client, { policy: "elsewhere" }));
	await t.browser().open(authorizePath(client, { policy: "recent" }), { label: "signed out" });
	await t.advance("1s");
	await authorize(t, browser, client, { policy: "recent" });
	await t.advance("2m");
	const login = t.status(await browser.open(authorizePath(client, { policy: "recent", prompt: "consent" })), 302);
	t.status(await signIn(browser, login.location!), 200);
	await t.advance("2m");
	await browser.open(authorizePath(client, { policy: "recent", prompt: "none" }));
	const acr = (essential: boolean, value: string) => JSON.stringify({ id_token: { acr: { essential, value } } });
	for (const [who, user] of [["ada", browser], ["bob", bob]] as const) {
		await authorize(t, user, client);
		await user.open(authorizePath(client, { claims: acr(true, "high") }), { label: `${who} essential` });
		await user.open(authorizePath(client, { claims: acr(true, "highest") }), { label: `${who} unknown` });
		await user.open(authorizePath(client, { claims: acr(false, "high"), acr_values: "0 high" }), { label: `${who} voluntary` });
	}
	const tokens = t.status(await exchange(app, client, await authorize(t, browser, client)), 200).body;
	t.observe("id token", decodeJwt(tokens.id_token));
});

scenario("oauth-par", "scopes, details and forms", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const client = await publicClient(app);
	await browser.open(authorizePath(client, { scope: undefined }), { label: "no scope" });
	await browser.open(authorizePath(client, { scope: "" }), { label: "empty scope" });
	await browser.open(authorizePath(client, { authorization_details: "[]" }), { label: "details nobody supports" });
	const send = (label: string, change: Params) => browser.request("/oauth2/authorize", { form: parameters(client, change) as any, headers: { "sec-fetch-mode": "navigate", accept: "text/html" }, label });
	await send("form", { custom: ["a", "b"], scope: "openid profile" });
	for (const name of ["state", "scope", "client_id", "redirect_uri", "response_type", "code_challenge"]) await send(`${name} twice`, { [name]: ["x", (Object.fromEntries(parameters(client)) as any)[name]] });
	await send("resource twice", { resource: ["https://a.example.com", "https://b.example.com"] });
	await send("malformed resource", { resource: ["https://a.example.com", "/b"] });
	await browser.open(authorizePath(client, { resource: "https://a.example.com#x" }), { label: "resource with a fragment" });
});

scenario("oauth-par", "codes without a redirect", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const client = await register(app, { token_endpoint_auth_method: "client_secret_post" });
	const open = await publicClient(app);
	const body = (who: any, change: Params = {}) => Object.fromEntries(parameters(who, { ...(who.client_secret ? { client_secret: who.client_secret } : {}), ...change }));
	const issue = (label: string, who: any, change: Params = {}, headers: Record<string, string> = {}) => browser.request("/codes/issue", { json: body(who, change), headers, label });
	await issue("no consent", client);
	await authorize(t, browser, client);
	await authorize(t, browser, open);
	const issued = t.status(await issue("consent", client), 200).body;
	const redeemed = t.status(await exchange(app, { client_id: client.client_id }, issued.code, {}, { client_secret: client.client_secret }), 200).body;
	t.observe("id token", decodeJwt(redeemed.id_token));
	t.status(await issue("no redirect", open, { redirect_uri: undefined }), 200);
	const key = await proofKey();
	await issue("bound", open, { dpop_jkt: key.thumbprint }, { dpop: await key.proof(t, "/codes/issue") });
	for (const [label, who, change] of [
		["wrong secret", { ...client, client_secret: "wrong" }],
		["no secret", { client_id: client.client_id }],
		["more scopes", client, { scope: "openid profile" }],
		["prompt consent", client, { prompt: "consent" }],
		["prompt login", client, { prompt: "login" }],
		["max_age", client, { max_age: "0" }],
		["satisfied max_age", client, { max_age: "3600", prompt: "none" }],
		["request_uri", client, { request_uri: "urn:x" }],
		["request object", client, { request: "x.y.z" }],
		["foreign redirect", client, { redirect_uri: "https://evil.example.net/callback" }],
		["policy", client, { policy: "refuse" }],
		["unknown client", { client_id: "unknown" }],
	] as [string, any, Params?][]) {
		await issue(label, who, change);
		await browser.request("/codes/check", { json: body(who, change), label: `check ${label}` });
	}
	t.observe("codes", (await t.db.rows("verification")).filter((row) => row.value.includes("authorization_code")).map((row) => JSON.parse(row.value)));
});

scenario("oauth-par-required", "only pushed requests", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const client = await publicClient(app, { require_pushed_authorization_requests: true });
	await browser.open(authorizePath(client));
	await push(app, client, { scope: "profile" }, { label: "without openid" });
	await push(app, client, { scope: undefined }, { label: "without a scope" });
	const { request_uri } = t.status(await push(app, client), 201).body;
	const other = t.browser();
	const consent = t.status(await signIn(other, t.status(await visit(other, client, request_uri), 302).location!), 200).body.url;
	t.check(parameter(t.status(await answer(other, consent), 200).body.url, "code"), "a code");
});

scenario("oauth-consent", "consents grow and shrink", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const client = await publicClient(app);
	const stored = async (label: string) => t.observe(label, await t.db.rows("oauthConsent"));
	const wide = await authorize(t, browser, client, { scope: "openid offline_access", resource: "https://api.example.com", claims: JSON.stringify({ userinfo: { email: null } }) });
	const narrow = await authorize(t, browser, client, { prompt: "consent", resource: "https://files.example.com" });
	await stored("after two requests");
	t.status(await exchange(app, client, wide), 200);
	t.status(await exchange(app, client, narrow), 200);
	await authorize(t, browser, client, { scope: "openid profile  email", prompt: "consent", claims: JSON.stringify({ userinfo: { email: null, name: null } }) }, { scope: " openid profile", claims: { userinfo: { name: null } } });
	await stored("after a refusal");
	const code = await authorize(t, browser, client, { scope: "openid profile", resource: "https://api.example.com" });
	const list = t.data(await browser.client.oauth2.getConsents());
	t.data(await browser.client.oauth2.updateConsent({ id: list[0].id, update: { scopes: ["openid"] } }));
	await exchange(app, client, code);
	const again = t.status(await browser.open(authorizePath(client, { scope: "openid profile" })), 302).location!;
	for (const [label, body] of Object.entries({ "more scopes": { scope: "openid email" }, "more claims": { claims: { userinfo: { name: null } } }, "empty reference": { reference_id: "" }, "no answer": { accept: undefined } })) await answer(browser, again, body, label);
	const late = parameter(t.status(await answer(browser, again), 200).body.url, "code");
	t.data(await browser.client.oauth2.deleteConsent({ id: list[0].id }));
	await exchange(app, client, late);
	await stored("after the deletion");
	t.observe("tokens", [await t.db.rows("oauthRefreshToken"), await t.db.rows("oauthAccessToken")]);
});

scenario("oauth-consent", "references", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const client = await publicClient(app);
	const page = async (change: Params = {}) => t.status(await browser.open(authorizePath(client, change)), 302).location!;
	await answer(browser, await page({ organization: "a" }));
	await browser.open(authorizePath(client, { organization: "a" }), { label: "known" });
	const code = parameter(t.status(await answer(browser, await page({ organization: "b" }), { reference_id: "c" }), 200).body.url, "code");
	const tokens = t.status(await exchange(app, client, code), 200).body;
	await browser.open(authorizePath(client, { organization: "foreign" }), { label: "foreign" });
	const location = await page();
	await answer(browser, location, { reference_id: "foreign" }, "foreign choice");
	await answer(browser, location, { accept: false, reference_id: "foreign" }, "denied");
	await answer(browser, location, {}, "no reference");
	const choose = await page({ choose: "1", organization: "d", scope: "openid profile" });
	const consent = t.status(await browser.request("/oauth2/continue", { json: { postLogin: true, oauth_query: pageQuery(choose) } }), 200).body.url;
	await answer(browser, consent);
	t.data(await browser.client.oauth2.getConsents());
	t.observe("tokens", [typeof tokens.access_token, await t.db.rows("oauthAccessToken")]);
});

scenario("oauth-frontchannel", "logout pages", async (t) => {
	t.world.on("client.example.com", () => ({ text: "ok" }));
	t.world.on("other.example.com", () => ({ text: "ok" }));
	const admin = t.browser();
	await t.signUp(admin);
	const app = t.browser();
	const create = async (body: Record<string, unknown>) => t.status(await t.call("adminCreateOAuthClient", { headers: admin.session, body: { redirect_uris: [redirectURI], skip_consent: true, enable_end_session: true, ...body } }), 201).body;
	const bye = "https://client.example.com/bye";
	const first = await create({ client_name: "First", post_logout_redirect_uris: [bye], frontchannel_logout_uri: "https://client.example.com/logout?a=1&sid=stale", frontchannel_logout_session_required: true, backchannel_logout_uri: "https://client.example.com/backchannel" });
	const second = await create({ client_name: "Second", redirect_uris: ["https://other.example.com/callback"], frontchannel_logout_uri: "https://other.example.com/logout", enable_end_session: false, subject_type: "pairwise" });
	const plain = await create({ client_name: "Plain", post_logout_redirect_uris: [bye] });
	const signedIn = async (...clients: any[]) => {
		const browser = t.browser();
		t.data(await browser.client.signIn.email({ email: "ada@example.com", password }));
		const tokens = [];
		for (const client of clients) {
			const redirect_uri = client.redirect_uris[0];
			const code = parameter(t.status(await browser.open(authorizePath(client, { redirect_uri })), 302).location, "code");
			tokens.push(t.status(await exchange(app, client, code, {}, { redirect_uri }), 200).body);
		}
		t.observe("sid", tokens.map(({ id_token }) => "sid" in decodeJwt(id_token)));
		return { browser, hint: tokens[0]!.id_token };
	};
	const end = (browser: Browser, query: Record<string, string>, label?: string) => browser.open(`/oauth2/end-session?${new URLSearchParams(query)}`, { label });
	const page = (reply: Reply) => t.observe("page", { frames: [...reply.text.matchAll(/<iframe[^>]*src="([^"]*)"/g)].map(([, src]) => src!.replace(/sid=[^&]*/, "sid=SID")), policy: reply.headers.get("content-security-policy"), referrer: reply.headers.get("referrer-policy") });

	let { browser, hint } = await signedIn(first, second, plain);
	page(t.status(await end(browser, { id_token_hint: hint, post_logout_redirect_uri: bye, state: `"&<` }, "with a redirect"), 200));
	t.data(await browser.client.getSession());
	({ browser, hint } = await signedIn(first));
	page(t.status(await end(browser, { id_token_hint: hint, post_logout_redirect_uri: "https://client.example.com/evil" }, "unregistered redirect"), 200));
	({ browser, hint } = await signedIn(plain));
	page(await end(browser, { id_token_hint: hint, post_logout_redirect_uri: bye }, "nobody to tell"));
	({ browser, hint } = await signedIn(plain, second));
	await browser.request("/oauth2/end-session", { query: { id_token_hint: hint, post_logout_redirect_uri: bye }, label: "script" });
	({ browser } = await signedIn(second));
	await browser.open("/oauth2/end-session");
	await browser.request("/oauth2/end-session/confirm", { form: { action: "confirm" }, headers: { accept: "text/html", "sec-fetch-mode": "navigate" } });
	const cleared = await t.call("adminUpdateOAuthClient", { headers: admin.session, body: { client_id: first.client_id, update: { frontchannel_logout_uri: null } } });
	t.status(cleared, 200);
	({ browser, hint } = await signedIn(first));
	await browser.request("/sign-out", { json: {} });
	t.observe("logout tokens", t.world.requests.filter((r) => r.request.url.includes("backchannel")).map((r) => decodeProtectedHeader((r.request.body as any).logout_token)));
	t.observe("access tokens", (await t.db.rows("oauthAccessToken")).map((row) => !!row.revoked));
});

scenario("oauth-frontchannel", "clients that may end sessions", async (t) => {
	const admin = t.browser();
	await t.signUp(admin);
	const app = t.browser();
	const bye = ["https://client.example.com/bye"];
	const elsewhere = ["https://elsewhere.example.com/bye"];
	const send = (label: string, metadata: Record<string, unknown>) => app.request("/oauth2/register", { json: { redirect_uris: [redirectURI], token_endpoint_auth_method: "none", post_logout_redirect_uris: bye, ...metadata }, headers: machine, label });
	const client = t.status(await send("allowed", { enable_end_session: false }), 201).body;
	await send("elsewhere", { post_logout_redirect_uris: [...bye, ...elsewhere] });
	const untrusted = t.status(await send("not allowed", { client_name: "Untrusted", post_logout_redirect_uris: elsewhere }), 201).body;
	const native = { application_type: "native", redirect_uris: ["com.example.app:/callback", "http://127.0.0.1/callback"] };
	await send("native", { ...native, post_logout_redirect_uris: ["com.example.app:/bye", "http://127.0.0.1:8123/bye"] });
	await send("other app", { ...native, post_logout_redirect_uris: ["com.other.app:/bye"] });
	for (const [label, uri] of Object.entries({ fine: "https://client.example.com/logout", "other origin": "https://other.example.com/logout", port: "https://client.example.com:8443/logout", http: "http://client.example.com/logout", fragment: "https://client.example.com/logout#", credentials: "https://u:p@client.example.com/logout", script: "javascript:alert(1)" })) await send(`front-channel ${label}`, { frontchannel_logout_uri: uri, frontchannel_logout_session_required: true });
	await send("algorithm", { id_token_signed_response_alg: "RS256" });
	await send("known algorithm", { id_token_signed_response_alg: "EdDSA" });
	await send("pushed requests", { require_pushed_authorization_requests: true });
	await admin.open(`/oauth2/end-session?${new URLSearchParams({ client_id: untrusted.client_id })}`);

	const own = t.status(await admin.request("/oauth2/create-client", { json: { redirect_uris: [redirectURI], post_logout_redirect_uris: bye, backchannel_logout_uri: "https://client.example.com/back", backchannel_logout_session_required: true, frontchannel_logout_uri: "https://client.example.com/front" } }), 201).body;
	const update = (label: string, change: Record<string, unknown>) => admin.request("/oauth2/update-client", { json: { client_id: own.client_id, update: change }, label });
	await update("elsewhere", { post_logout_redirect_uris: elsewhere });
	await update("redirects without the front-channel URI", { redirect_uris: ["https://new.example.com/callback"] });
	await update("no front-channel URI", { frontchannel_logout_uri: null, redirect_uris: ["https://new.example.com/callback"], post_logout_redirect_uris: [...bye, "https://new.example.com/bye"] });
	await update("no back-channel URI", { backchannel_logout_uri: null });
	await update("algorithm", { id_token_signed_response_alg: "RS256" });
	const administer = (label: string, client_id: string, change: Record<string, unknown>) => t.call("adminUpdateOAuthClient", { headers: admin.session, body: { client_id, update: change } }).then((r) => t.observe(label, r.status));
	await administer("take back", client.client_id, { enable_end_session: false });
	await administer("give", client.client_id, { enable_end_session: true });
	await administer("give elsewhere", untrusted.client_id, { enable_end_session: true });
	await administer("more than that", client.client_id, { enable_end_session: true, client_name: "x" });
	await administer("expires", own.client_id, { client_secret_expires_at: Math.floor(t.now() / 1000) + 600 });
	await administer("a span", own.client_id, { client_secret_expires_at: "90d" });
	await administer("no span", own.client_id, { client_secret_expires_at: "soon" });
	await administer("never", own.client_id, { client_secret_expires_at: 0 });
	await administer("metadata", own.client_id, { metadata: { team: "a" } });
	await administer("no metadata", own.client_id, { metadata: {} });
	await admin.request("/oauth2/get-client", { query: { client_id: own.client_id } });
});

scenario("oauth-device", "approval on the pages of the provider", async (t) => {
	const admin = t.browser();
	await t.signUp(admin);
	const [device, bob] = [t.browser(), t.browser()];
	await t.signUp(bob, "bob@example.com");
	const grant = "urn:ietf:params:oauth:grant-type:device_code";
	const create = async (body: Record<string, unknown> = {}) => t.status(await t.call("adminCreateOAuthClient", { headers: admin.session, body: { client_name: "TV", token_endpoint_auth_method: "none", grant_types: [grant, "refresh_token"], scope: "openid profile offline_access", application_type: "native", ...body } }), 201).body;
	const tv = await create();
	const start = async (client = tv, scope: string | undefined = "openid offline_access") => t.status(await device.request("/device/code", { form: { client_id: client.client_id, ...(scope ? { scope } : {}) }, headers: machine }), 200).body;
	const ask = async (browser: Browser, code: string, label?: string) => (await browser.open(`/oauth2/authorize?user_code=${encodeURIComponent(code)}`, { label })).location!;
	const poll = (code: any, label: string, client = tv) => device.request("/oauth2/token", { form: { grant_type: grant, client_id: client.client_id, device_code: code.device_code }, headers: machine, label });

	const code = await start();
	const stranger = t.browser();
	await ask(stranger, "WRONG", "signed out, wrong code");
	const consent = t.status(await signIn(stranger, await ask(stranger, code.user_code, "signed out")), 200).body.url;
	await ask(stranger, "WRONG", "wrong code");
	await answer(stranger, consent, { scope: "openid" }, "narrowed");
	await answer(stranger, consent, {}, "again");
	await answer(stranger, consent, { accept: false }, "denied too late");
	await ask(stranger, code.user_code, "decided");
	await poll(code, "narrowed");
	await answer(bob, await ask(bob, (await start(tv, "")).user_code, "no scopes"));
	await bob.request("/device/approve", { json: { userCode: (await start()).user_code }, label: "standalone" });
	await bob.request("/device/deny", { json: { userCode: (await start()).user_code }, label: "standalone" });
	await bob.request("/device", { query: { user_code: (await start()).user_code }, label: "standalone" });

	const skip = await create({ skip_consent: true });
	await answer(bob, await ask(bob, (await start(skip)).user_code, "skips consent"));
	await ask(bob, (await start(skip)).user_code, "consent is there");
	const [kept, dropped] = [await start(), await start()];
	await answer(bob, await ask(bob, kept.user_code));
	await answer(bob, await ask(bob, dropped.user_code));
	t.status(await poll(kept, "approved"), 200);
	for (const { id, clientId } of t.data(await bob.client.oauth2.getConsents())) if (clientId === tv.client_id) t.data(await bob.client.oauth2.deleteConsent({ id }));
	await poll(dropped, "consent deleted");
	const pending = await start();
	const open = await ask(bob, pending.user_code);
	t.status(await t.call("adminUpdateOAuthClient", { headers: admin.session, body: { client_id: tv.client_id, update: { disabled: true } } }), 200);
	await answer(bob, open, {}, "client disabled");
	const late = await start(skip);
	const page = await ask(bob, late.user_code);
	await t.advance("9m");
	await bob.request("/oauth2/continue", { json: { selected: true, oauth_query: pageQuery(page) }, label: "continued without a decision" });
	t.observe("codes", await t.db.rows("deviceCode"));
	t.observe("consents", await t.db.rows("oauthConsent"));
});
