import { createHash } from "node:crypto";
import type { Browser } from "../src/browser.ts";
import { type Context, scenario } from "../src/scenario.ts";
import { keySet, signToken } from "../src/world/keys.ts";
import type { WorldResponse } from "../src/world/index.ts";

// Client ID metadata documents and an MCP server behind access tokens. The basic
// flow with both is in enterprise-oauth.ts.

const origin = "https://client.example.net";
const redirectURI = `${origin}/callback`;
const verifier = "verifier-0123456789-0123456789-0123456789-abc";
const challenge = createHash("sha256").update(verifier).digest("base64url");
const machine = { origin: null, "sec-fetch-site": null, "sec-fetch-mode": null, "sec-fetch-dest": null };
const resource = "https://api.example.com/mcp";

const authorizePath = (clientId: string, params: Record<string, string> = {}) =>
	`/oauth2/authorize?${new URLSearchParams({ response_type: "code", client_id: clientId, redirect_uri: redirectURI, scope: "openid", state: "s", code_challenge: challenge, code_challenge_method: "S256", ...params })}`;

const documentOf = (clientId: string, members: Record<string, unknown> = {}) => ({ client_id: clientId, client_name: "Client", redirect_uris: [redirectURI], token_endpoint_auth_method: "none", ...members });

/** Answers for the paths of the client's server. */
function publish(t: Context, hosts = ["client.example.net"]) {
	const answers = new Map<string, WorldResponse | ((headers: Record<string, string>) => WorldResponse)>();
	for (const host of hosts) {
		t.world.on(host, ({ url, headers }) => {
			const answer = answers.get(url.href);
			return typeof answer === "function" ? answer(headers) : answer;
		});
	}
	return answers;
}

async function code(t: Context, browser: Browser, clientId: string, params: Record<string, string> = {}): Promise<string> {
	let { location } = await browser.open(authorizePath(clientId, params), { label: "authorize" });
	if (location?.includes("/consent?")) {
		const query = new URL(location, t.baseURL).search.slice(1);
		location = t.status(await browser.request("/oauth2/consent", { json: { accept: true, oauth_query: query } }), 200).body.url;
	}
	const value = location && new URL(location, t.baseURL).searchParams.get("code");
	t.check(value, `a code, got ${location}`);
	return value as string;
}

async function signedIn(t: Context): Promise<Browser> {
	const browser = t.browser();
	await t.signUp(browser);
	return browser;
}

scenario("cimd", "documents that are refused", async (t) => {
	const browser = await signedIn(t);
	const answers = publish(t);
	const json = { headers: { "content-type": "application/json" } };
	const documents: Record<string, Record<string, unknown>> = {
		"other id": { client_id: `${origin}/other.json` },
		"id with a space": { client_id: `${origin}/id with a space ` },
		"no id": { client_id: undefined },
		"empty id": { client_id: "" },
		secret: { client_secret: "x" },
		"secret expiry": { client_secret_expires_at: 0 },
		"skipped consent": { skip_consent: true },
		"two forbidden members": { require_pkce: false, disabled: false },
		"stored name": { redirectUris: [redirectURI] },
		"back-channel logout": { backchannel_logout_uri: `${origin}/logout` },
		"back-channel logout session": { backchannel_logout_session_required: true },
		"basic auth": { token_endpoint_auth_method: "client_secret_basic" },
		"secret jwt": { token_endpoint_auth_method: "client_secret_jwt" },
		"unknown auth": { token_endpoint_auth_method: "tls_client_auth" },
		"private key without keys": { token_endpoint_auth_method: "private_key_jwt" },
		"private key in public": { jwks: { keys: [{ kty: "EC", crv: "P-256", x: "x", y: "y", d: "d" }] } },
		"no keys": { jwks: { keys: [] } },
		"list of keys": { jwks: [{ kty: "RSA", n: "n", e: "AQAB" }] },
		"keys with credentials": { jwks_uri: "https://user:pass@client.example.net/keys" },
		"keys with a fragment": { jwks_uri: `${origin}/keys#1` },
		"keys at no URL": { jwks_uri: "keys" },
		"keys on another origin": { token_endpoint_auth_method: "private_key_jwt", jwks_uri: "https://keys.example.com/keys" },
		"no redirect": { redirect_uris: [] },
		"redirect to ftp": { redirect_uris: ["ftp://client.example.net/callback"] },
		"redirect to an odd scheme": { redirect_uris: ["com.-example:/callback"] },
		"redirect without a host": { redirect_uris: ["com.example.app:callback"] },
		"web client on localhost": { application_type: "web", redirect_uris: ["http://127.0.0.1:5000/callback"] },
		"unknown application type": { application_type: "desktop" },
		"contacts are no list": { contacts: "me@example.net" },
		"scope is a list": { scope: ["openid"] },
		"unknown scope": { scope: "admin" },
		"implicit flow": { response_types: ["token"] },
		"unknown grant": { grant_types: ["urn:example:grant"] },
		"no code grant": { grant_types: ["client_credentials"], response_types: ["code"] },
		"home page of the server": { client_uri: "http://169.254.169.254/latest" },
		"logo at localhost": { logo_uri: "https://localhost/logo.png" },
		"script as terms": { tos_uri: "javascript:alert(1)" },
		"policy with credentials": { policy_uri: "https://user:pass@client.example.net/" },
		"logo at no URL": { logo_uri: "logo.png" },
		"logout elsewhere": { post_logout_redirect_uris: ["https://elsewhere.example.net/bye"] },
		"logout to an app with a host": { post_logout_redirect_uris: ["cursor://anysphere.cursor-mcp/bye"] },
		"logout to ftp": { post_logout_redirect_uris: ["ftp://client.example.net/bye"] },
		"blank name": { client_name: "  " },
		"pairwise without a secret": { subject_type: "pairwise" },
	};
	for (const [name, members] of Object.entries(documents)) {
		const id = `${origin}/${encodeURIComponent(name)}.json`;
		answers.set(id, { json: documentOf(id, members) });
		await browser.open(authorizePath(id), { label: name });
	}
	const raw: Record<string, WorldResponse> = {
		"not JSON": { text: "{", ...json },
		empty: { text: "", ...json },
		null: { json: null },
		"a list": { json: [] },
		"a string": { json: "client" },
		"byte order mark": { text: `\ufeff${JSON.stringify(documentOf(`${origin}/${encodeURIComponent("byte order mark")}.json`))}`, ...json },
		"HTML type": { text: "{}", headers: { "content-type": "text/html" } },
		"JSON-like type": { text: "{}", headers: { "content-type": "application/jsonp" } },
		"too large": { text: `{"x":"${"x".repeat(5200)}"}`, ...json },
		redirect: { status: 302, headers: { location: `${origin}/elsewhere.json` } },
		"redirect to nowhere": { status: 302 },
		created: { status: 201, json: {} },
		"not modified": { status: 304 },
		gone: { status: 410 },
		"too many requests": { status: 429 },
		unavailable: { status: 503 },
	};
	for (const [name, answer] of Object.entries(raw)) {
		const id = `${origin}/${encodeURIComponent(name)}.json`;
		answers.set(id, answer);
		await browser.open(authorizePath(id), { label: name });
	}
	for (const id of ["https://client.example.net", "https:client.example.net/a.json", "https://client.example.net/a/../b.json", "https://client.example.net/%2e/b.json", "https://client.example.net/a.json#1", "https://user@client.example.net/a.json", "https://10.0.0.1/a.json", "https://[::1]/a.json", "https://0x7f.1/a.json", "https://metadata.google.internal/a.json", "https://blocked.example.net/a.json", "https://client.example.net\\a.json", "http://client.example.net/a.json", "client.example.net/a.json"]) {
		await browser.open(authorizePath(id), { label: `id ${id}` });
	}
});

scenario("cimd", "documents that are accepted", async (t) => {
	const browser = await signedIn(t);
	const answers = publish(t);
	const documents: Record<string, Record<string, unknown>> = {
		full: {
			client_uri: "https://www.example.org/about", logo_uri: "https://cdn.example.org/logo.png", tos_uri: `${origin}/tos`, policy_uri: `${origin}/policy`, contacts: ["me@example.net"], software_id: "client", software_version: "1.0", software_statement: "a.b.c",
			post_logout_redirect_uris: [`${origin}/bye`, "http://localhost:3000/bye", "com.example.app:/bye"], scope: "openid profile", application_type: "web", grant_types: ["authorization_code", "refresh_token"], response_types: ["code"], dpop_bound_access_tokens: true, subject_type: "public",
		},
		"unknown members": { name: "x", metadata: { a: 1 }, clientCredentialsScopes: ["items:read"], client_credentials_scopes: ["items:read"], public: true, "https://example.com/custom": {} },
		"known and unknown grants": { grant_types: ["authorization_code", "urn:example:grant"] },
		"apps and pages": { redirect_uris: [redirectURI, "http://127.0.0.1:5000/callback", "http://localhost/callback", "com.example.app:/callback", "cursor://anysphere.cursor-mcp/oauth/callback"] },
		"no name": { client_name: undefined },
		"name with spaces": { client_name: "  Client  " },
		"no auth method": { token_endpoint_auth_method: undefined },
		"private key": { token_endpoint_auth_method: "private_key_jwt", jwks: await keySet() },
		"keys elsewhere": { token_endpoint_auth_method: "private_key_jwt", jwks_uri: "https://keys.example.org/keys" },
	};
	for (const [name, members] of Object.entries(documents)) {
		const id = `${origin}/${encodeURIComponent(name)}.json`;
		answers.set(id, { json: documentOf(id, members), headers: { "content-type": "application/oauth-client-metadata+json; charset=utf-8" } });
		t.check((await browser.open(authorizePath(id), { label: name })).location?.includes("/consent?"), `${name} is accepted`);
		await browser.request(`/oauth2/public-client?client_id=${encodeURIComponent(id)}`, { label: `${name}: public client` });
	}
	// The text of the id counts, not the URL.
	for (const id of ["HTTPS://client.example.net/upper.json", "https://client.example.net:443/port.json", "https://client.example.net/", "https://client.example.net/query.json?v=1", "https://client.example.net/ä b.json"]) {
		answers.set(new URL(id).href, { json: documentOf(id) });
		await browser.open(authorizePath(id), { label: `id ${id}` });
	}
});

scenario("cimd", "a client whose document changes", async (t) => {
	const browser = await signedIn(t);
	const answers = publish(t);
	const id = `${origin}/client.json`;
	const keys = await keySet();
	const steps: Record<string, Record<string, unknown>> = {
		first: { client_name: "First", client_uri: `${origin}/about`, contacts: ["me@example.net"], post_logout_redirect_uris: [`${origin}/bye`], software_id: "client", dpop_bound_access_tokens: true },
		same: { client_name: "First", client_uri: `${origin}/about`, contacts: ["me@example.net"], post_logout_redirect_uris: [`${origin}/bye`], software_id: "client", dpop_bound_access_tokens: true },
		bare: { client_name: undefined },
		keys: { client_name: "Keys", token_endpoint_auth_method: "private_key_jwt", jwks: keys, grant_types: ["authorization_code", "client_credentials"] },
		"keys at a URL": { client_name: "Keys", token_endpoint_auth_method: "private_key_jwt", jwks_uri: `${origin}/keys` },
		"no code grant": { client_name: "Machine", redirect_uris: undefined, token_endpoint_auth_method: "private_key_jwt", jwks: keys, grant_types: ["client_credentials"] },
	};
	for (const [name, members] of Object.entries(steps)) {
		answers.set(id, { json: documentOf(id, members) });
		await browser.request(`/oauth2/public-client?client_id=${encodeURIComponent(id)}`, { label: name });
		t.observe(`${name}: stored`, await t.db.row("oauthClient", { clientId: id }));
		await t.advance("2s");
	}
	await t.db.update("oauthClient", { disabled: true, skipConsent: true, enableEndSession: true }, { clientId: id });
	answers.set(id, { json: documentOf(id) });
	await browser.open(authorizePath(id), { label: "disabled by the operator" });
	t.observe("stored for a disabled client", await t.db.row("oauthClient", { clientId: id }));
});

scenario("cimd", "a server with problems", async (t) => {
	const browser = await signedIn(t);
	const answers = publish(t);
	const id = `${origin}/client.json`;
	const good = { json: documentOf(id) };
	const open = (label: string) => browser.open(authorizePath(id, { state: label }), { label });
	const answer = async (label: string, value: WorldResponse) => {
		answers.set(id, value);
		return open(label);
	};
	await answer("unavailable before the first time", { status: 503 });
	t.check((await answer("good", good)).location?.includes("/consent?"), "the document is accepted");
	t.check((await answer("unavailable", { status: 503 })).location?.includes("/consent?"), "the stored client stands in");
	await open("not asked again");
	await t.advance("61s");
	await answer("bad gateway", { status: 502 });
	await t.advance("61s");
	t.status(await answer("gone", { status: 404 }), 400);
	t.status(await answer("unavailable after it was gone", { status: 503 }), 400);
	await answer("good again", good);
	await answer("unavailable once more", { status: 503 });
	await t.advance("62m");
	t.status(await open("too long"), 400);
	await answer("back", good);
	await answer("document the provider refuses", { json: documentOf(id, { scope: "admin" }) });
	t.status(await answer("unavailable after that", { status: 503 }), 400);
});

scenario("cimd", "private_key_jwt", async (t) => {
	const browser = await signedIn(t);
	const answers = publish(t, ["client.example.net", "keys.example.org"]);
	const app = t.browser();
	let n = 0;
	for (const [name, uri] of Object.entries({ "own origin": `${origin}/keys`, "another origin": "https://keys.example.org/keys" })) {
		const id = `${origin}/${encodeURIComponent(name)}.json`;
		answers.set(id, { json: documentOf(id, { token_endpoint_auth_method: "private_key_jwt", jwks_uri: uri }) });
		answers.set(uri, { json: await keySet(), cacheable: true });
		const value = await code(t, browser, id);
		const now = Math.floor(t.now() / 1000);
		const assertion = await signToken({ iss: id, sub: id, aud: `${t.baseURL}/api/auth/oauth2/token`, iat: now, exp: now + 60, jti: `jti-${++n}` });
		const form = { grant_type: "authorization_code", code: value, redirect_uri: redirectURI, code_verifier: verifier, client_id: id, client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", client_assertion: assertion };
		t.status(await app.request("/oauth2/token", { form, headers: machine, label: name }), 200);
	}
});

scenario("mcp", "lifetime of client documents", async (t) => {
	const browser = await signedIn(t);
	const answers = publish(t);
	const revalidated = (first: Record<string, string>, later: Record<string, string>) => (headers: Record<string, string>) => headers["if-none-match"] || headers["if-modified-since"] ? { status: 304, headers: later } : first;
	const kinds: Record<string, Record<string, string>> = {
		"no headers": {},
		"max-age": { "cache-control": "max-age=60" },
		"s-maxage": { "cache-control": "s-maxage=60, max-age=600" },
		"longer than allowed": { "cache-control": "public, max-age=86400" },
		aged: { "cache-control": "max-age=60", age: "55" },
		"no-store": { "cache-control": "no-store", etag: '"x"' },
		private: { "cache-control": "private, max-age=600" },
		"vary by everything": { "cache-control": "max-age=600", vary: "accept, *" },
		"no-cache with a tag": { "cache-control": "no-cache", etag: '"v1"' },
		"no-cache with a date": { "cache-control": "no-cache", "last-modified": "Wed, 29 Jul 2026 14:00:00 GMT" },
		"no-cache": { "cache-control": "no-cache" },
		"broken max-age": { "cache-control": "max-age=soon", etag: '"v1"' },
		"two max-ages": { "cache-control": "max-age=600, max-age=0", etag: '"v1"' },
		"expires in the past": { expires: "0" },
	};
	const waits = ["3s", "10s", "70s", "3600s"];
	const ids = Object.entries(kinds).map(([name, headers]) => {
		const id = `${origin}/${encodeURIComponent(name)}.json`;
		const first = { json: documentOf(id), headers } as any;
		answers.set(id, name === "no-store" ? first : revalidated(first, {}));
		return [name, id] as const;
	});
	for (const wait of ["0s", ...waits]) {
		await t.advance(wait);
		// A minute has its limits, so that not all kinds come every time.
		for (const [name, id] of ids) await browser.open(authorizePath(id), { label: `${name} after ${wait}` });
		await t.advance("61s");
	}
});

scenario("mcp", "a server behind access tokens", async (t) => {
	const browser = await signedIn(t);
	const answers = publish(t);
	const app = t.browser();
	const id = `${origin}/client.json`;
	answers.set(id, { json: documentOf(id, { grant_types: ["authorization_code", "refresh_token"] }), headers: { "cache-control": "max-age=600" } });
	const tokens = async (scope: string) => {
		const form = { grant_type: "authorization_code", code: await code(t, browser, id, { scope, resource }), redirect_uri: redirectURI, code_verifier: verifier, client_id: id, resource };
		return t.status(await app.request("/oauth2/token", { form, headers: machine }), 200).body;
	};
	const call = (path: string, authorization: string | undefined, label: string) => app.root(path, { method: "POST", json: { jsonrpc: "2.0", id: 1, method: "tools/list" }, headers: { ...machine, ...(authorization ? { authorization } : {}) }, label });
	for (const path of ["/mcp", "/mcp/tools", "/mcp/admin"]) t.status(await call(path, undefined, `${path} without a token`), 401);
	const { access_token: weak } = await tokens("openid");
	const { access_token: strong } = await tokens("openid tools:call");
	for (const path of ["/mcp", "/mcp/tools", "/mcp/admin"]) {
		await call(path, `Bearer ${weak}`, `${path} without a scope`);
		await call(path, `Bearer ${strong}`, `${path} with a scope`);
	}
	const session = t.data(await browser.client.$fetch("/token")).token;
	const wrong: Record<string, string> = { garbage: "Bearer garbage", "session token": `Bearer ${session}`, "other signature": `Bearer ${strong.slice(0, -8)}AAAAAAAA`, "basic auth": "Basic dXNlcjpwYXNz", "no scheme": strong, "only a scheme": "Bearer", "DPoP scheme": `DPoP ${strong}`, "DPoP garbage": "DPoP garbage", "lower case": `bearer ${strong}` };
	for (const [name, authorization] of Object.entries(wrong)) await call("/mcp", authorization, name);
	await t.advance("2h");
	await call("/mcp", `Bearer ${strong}`, "expired");
});
