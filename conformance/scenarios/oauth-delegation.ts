import { createHash, createPrivateKey, generateKeyPairSync, randomUUID } from "node:crypto";
import { calculateJwkThumbprint, decodeJwt, exportJWK, SignJWT } from "jose";
import type { Browser } from "../src/browser.ts";
import { type Context, interop, scenario } from "../src/scenario.ts";
import { internalHost } from "../src/world/index.ts";

const origin = "http://localhost:3000";
const redirectURI = "https://client.example.com/callback";
const verifier = "verifier-0123456789-0123456789-0123456789-abc";
const challenge = createHash("sha256").update(verifier).digest("base64url");
const machine = { origin: null, "sec-fetch-site": null, "sec-fetch-mode": null, "sec-fetch-dest": null };
const [api, files, tools] = ["https://api.example.com", "https://files.example.com", "https://tools.example.com"];
const strong = "urn:example:acr:strong";
const cibaGrant = "urn:openid:params:grant-type:ciba";
const exchangeGrant = "urn:ietf:params:oauth:grant-type:token-exchange";
const accessTokenType = "urn:ietf:params:oauth:token-type:access_token";
const poll = { backchannel_token_delivery_mode: "poll" };
const pingAt = (endpoint: string) => ({ backchannel_token_delivery_mode: "ping", backchannel_client_notification_endpoint: endpoint });
const payment = { type: "payment", actions: ["initiate"], locations: [api], amount: { currency: "EUR", value: "123.50" } };
type Params = Record<string, string | string[] | undefined>;

const pairs = (all: Params): any => Object.entries(all).flatMap(([name, v]) => (v === undefined ? [] : [v].flat().map((v) => [name, v] as [string, string])));
const basic = (client: any, secret = client.client_secret) => ({ ...machine, authorization: `Basic ${Buffer.from(`${client.client_id}:${secret}`).toString("base64")}` });
type More = { label?: string; headers?: Record<string, string | null> };
const post = (app: Browser, path: string, client: any, form: Params, { label, headers }: More = {}) =>
	app.request(path, { form: pairs(client?.client_secret || !client ? form : { client_id: client.client_id, ...form }), headers: { ...(client?.client_secret ? basic(client) : machine), ...headers }, label });
const token = (app: Browser, client: any, form: Params, more?: More) => post(app, "/oauth2/token", client, form, more);
const introspect = (app: Browser, client: any, value: string, label?: string) => post(app, "/oauth2/introspect", client, { token: value }, { label });

for (const config of ["ciba", "ciba-own-page", "ciba-documents", "oauth-exchange", "mcp-records"]) {
	scenario(config, "discovery documents", async (t) => {
		for (const path of ["/.well-known/openid-configuration", "/.well-known/oauth-authorization-server/api/auth"]) await t.browser().root(path, {});
		t.observe("structure", await t.db.structure());
	});
}

/** Creates a client as an administrator does. */
async function create(t: Context, admin: Browser, body: Record<string, unknown> = {}): Promise<any> {
	return t.status(await t.call("adminCreateOAuthClient", { headers: admin.session, body: { client_name: "Agency", skip_consent: true, ...body } }), 201).body;
}

/** A key for DPoP proofs. */
async function proofKey() {
	const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
	const jwk = await exportJWK(publicKey);
	return {
		thumbprint: await calculateJwkThumbprint(jwk),
		proof: async (t: Context, method: string, url: string, { nonce, accessToken }: { nonce?: string; accessToken?: string } = {}) =>
			new SignJWT({ htm: method, htu: url, jti: randomUUID(), iat: Math.floor(t.now() / 1000), nonce, ath: accessToken && createHash("sha256").update(accessToken).digest("base64url") })
				.setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk })
				.sign(createPrivateKey(privateKey.export({ format: "pem", type: "pkcs8" }) as string)),
	};
}

// Client-initiated backchannel authentication.

const agency = (t: Context, admin: Browser, body: Record<string, unknown> = {}, metadata: Record<string, unknown> = poll) =>
	create(t, admin, { grant_types: [cibaGrant], skip_consent: undefined, metadata, ...body });
const start = (app: Browser, client: any, form: Params = {}, more?: More) => post(app, "/oauth2/bc-authorize", client, { scope: "openid profile", login_hint: "ada@example.com", ...form }, more);
const collect = (app: Browser, client: any, auth_req_id: string, label: string, form: Params = {}, headers?: Record<string, string>) => token(app, client, { grant_type: cibaGrant, auth_req_id, ...form }, { label, headers });
const answer = (browser: Browser, page: string, accept: boolean, more: Record<string, unknown> = {}, label?: string) =>
	browser.request("/oauth2/consent", { json: { accept, oauth_query: new URL(page, origin).search.slice(1), ...more }, label });

/** Starts a request and returns it with the message to the user. */
async function begin(t: Context, app: Browser, client: any, form: Params = {}) {
	const { auth_req_id } = t.status(await start(app, client, form), 200).body;
	return { id: auth_req_id as string, message: await t.mail("ciba-request") };
}

/** Goes from the link to the consent page. */
async function open(t: Context, browser: Browser, url: string): Promise<string> {
	const { location } = await browser.open(url);
	t.check(location?.includes("/consent?"), `the consent page, got ${location}`);
	return location!;
}

async function approve(t: Context, browser: Browser, url: string, more: Record<string, unknown> = {}) {
	const { body } = t.status(await answer(browser, await open(t, browser, url), true, more), 200);
	t.check(body.url.includes("status=approved"), `approved, got ${body.url}`);
}

scenario("ciba", "approve and deny", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const client = await agency(t, browser);
	const other = await agency(t, browser, { client_name: "Other" });

	const first = await begin(t, app, client, { binding_message: "Code 4821 コード", acr_values: `${strong}  0`, resource: [api, files] });
	await collect(app, client, first.id, "pending");
	await collect(app, client, first.id, "too fast");
	await collect(app, other, first.id, "another client");
	await approve(t, browser, first.message.url);
	await browser.open(first.message.url, { label: "again" });
	await collect(app, other, first.id, "approved, another client");
	await collect(app, client, first.id, "resource nobody has approved", { resource: tools });
	await collect(app, client, first.id, "details on the poll", { authorization_details: "[]" });
	t.status(await collect(app, client, first.id, "one resource", { resource: files }), 200);
	await collect(app, client, first.id, "used");

	const second = await begin(t, app, client);
	const page = await open(t, browser, second.message.url);
	await answer(browser, page, false, {}, "deny");
	await answer(browser, page, true, {}, "accept afterwards");
	await collect(app, client, second.id, "denied");
	await collect(app, client, second.id, "gone");
	await collect(app, client, "unknown", "unknown");
	await token(app, client, { grant_type: cibaGrant }, { label: "no id" });

	// The user takes scopes away.
	const third = await begin(t, app, client);
	const consent = await open(t, browser, third.message.url);
	await answer(browser, consent, true, { scope: "profile" }, "without openid");
	await answer(browser, consent, true, { scope: "openid" }, "without profile");
	t.status(await collect(app, client, third.id, "fewer scopes"), 200);

	const late = await begin(t, app, client, { requested_expiry: "60" });
	await t.advance("61s");
	await browser.open(late.message.url, { label: "expired" });
	await collect(app, client, late.id, "expired");
	await begin(t, app, client); // deletes what has expired
	t.observe("requests", (await t.db.rows("cibaRequest")).length);
});

scenario("ciba", "only the user who was asked", async (t) => {
	const [ada, eve] = [t.browser(), t.browser()];
	await t.signUp(ada);
	await t.signUp(eve, "eve@example.com", "Eve");
	const app = t.browser();
	const client = await agency(t, ada, { skip_consent: true });
	const { id, message } = await begin(t, app, client, { binding_message: "Code 9" });
	await eve.open(message.url, { label: "somebody else" });
	const page = await open(t, ada, message.url);
	await answer(eve, page, true, {}, "somebody else accepts");
	await answer(eve, page, false, {}, "somebody else denies");
	await ada.open(message.url.replace(/=.*/, "=unknown"), { label: "unknown request" });

	const signedOut = t.browser();
	const { location } = await signedOut.open(message.url, { label: "signed out" });
	const signedIn = await signedOut.request("/sign-in/email", { json: { email: "ada@example.com", password: "password1234", oauth_query: new URL(location!, origin).search.slice(1) } });
	t.status(await answer(signedOut, signedIn.body.url, true), 200);
	t.status(await collect(app, client, id, "approved"), 200);
});

scenario("ciba", "refused requests", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const client = await agency(t, browser);
	const wrong: Record<string, Params> = {
		"no openid": { scope: "profile" },
		"no scope": { scope: undefined },
		"unknown scope": { scope: "openid admin" },
		"scope twice": { scope: ["openid", "profile"] },
		"line break": { binding_message: "line\nbreak" },
		"other direction": { binding_message: "Code \u202e1234" },
		"long message": { binding_message: "x".repeat(65) },
		"unknown user": { login_hint: "nobody@example.com" },
		"no hint": { login_hint: undefined },
		"empty hint": { login_hint: "" },
		"two hints": { id_token_hint: "x" },
		"token as a hint": { login_hint: undefined, id_token_hint: "x" },
		"other hint": { login_hint: undefined, login_hint_token: "x" },
		"expiry of zero": { requested_expiry: "0" },
		"negative expiry": { requested_expiry: "-5" },
		"half a second": { requested_expiry: "0.5" },
		"expiry is no number": { requested_expiry: "soon" },
		"long acr_values": { acr_values: "x".repeat(1025) },
		"resource is no URI": { resource: "not a uri" },
		"resource with a fragment": { resource: `${api}#a` },
		"unknown resource": { resource: "https://unknown.example.com" },
		"resource without openid": { resource: tools },
		"broken details": { authorization_details: "[{" },
		"details are no list": { authorization_details: JSON.stringify(payment) },
		"no details": { authorization_details: "[]" },
		"long details": { authorization_details: JSON.stringify([{ ...payment, amount: " ".repeat(1400) }]) },
		"detail without a type": { authorization_details: '[{"actions":["x"]}]' },
		"detail is no object": { authorization_details: '["payment"]' },
		"unknown type": { authorization_details: '[{"type":"toString"}]' },
		"actions are no list": { authorization_details: '[{"type":"payment","actions":"x"}]' },
		"unknown member": { authorization_details: '[{"type":"payment","debtor":"x"}]' },
		"bad notification token": { client_notification_token: "has spaces" },
		"long notification token": { client_notification_token: "x".repeat(1025) },
	};
	for (const [name, form] of Object.entries(wrong)) await start(app, client, form, { label: name });
	for (const requested_expiry of ["60", "9999", "1e2"]) await start(app, client, { requested_expiry }, { label: `expires in ${requested_expiry}` });
	await app.request("/oauth2/bc-authorize", { json: { scope: "openid", login_hint: "ada@example.com" }, headers: basic(client), label: "JSON" });

	const request = { scope: "openid", login_hint: "ada@example.com" };
	const open = await agency(t, browser, { token_endpoint_auth_method: "none" });
	const other = await create(t, browser, { redirect_uris: [redirectURI] });
	await start(app, open, {}, { label: "public client" });
	await collect(app, open, "x", "public client polls");
	await start(app, other, {}, { label: "client without the grant" });
	await start(app, { client_id: client.client_id, client_secret: "wrong" }, {}, { label: "wrong secret" });
	const nobody: Record<string, Params> = { "no client": {}, "no secret": { client_id: client.client_id }, "wrong secret in the form": { client_id: client.client_id, client_secret: "wrong" }, "unknown client": { client_id: "unknown" } };
	for (const [name, form] of Object.entries(nobody)) await post(app, "/oauth2/bc-authorize", null, { ...request, ...form }, { label: name });
	await start(app, null, {}, { headers: { authorization: "Bearer x" }, label: "bearer token" });
	await t.db.update("oauthClient", { metadata: "{}" }, { clientId: client.client_id });
	await start(app, client, {}, { label: "client without a delivery mode" });
});

scenario("ciba", "registration", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const kinds: Record<string, Record<string, unknown>> = {
		"no mode": {},
		push: { backchannel_token_delivery_mode: "push" },
		"ping to nowhere": { backchannel_token_delivery_mode: "ping" },
		"ping without TLS": pingAt("http://client.example.com/ciba"),
		"ping to loopback": pingAt("https://127.0.0.1/ciba"),
		"ping to a fragment": pingAt("https://client.example.com/ciba#x"),
		"ping with credentials": pingAt("https://user@client.example.com/ciba"),
		"ping to no URL": pingAt("ciba"),
		ping: pingAt("https://client.example.com/ciba"),
		"unknown type of details": { ...poll, authorization_details_types: ["other"] },
		"types are no list": { ...poll, authorization_details_types: "payment" },
		"no types": { ...poll, authorization_details_types: [] },
		types: { ...poll, authorization_details_types: ["payment"], unknown_member: "x" },
	};
	const app = t.browser();
	for (const [name, metadata] of Object.entries(kinds)) {
		await t.call("adminCreateOAuthClient", { headers: browser.session, body: { client_name: name, grant_types: [cibaGrant], metadata } });
		await app.request("/oauth2/register", { json: { client_name: name, grant_types: [cibaGrant], token_endpoint_auth_method: "client_secret_basic", ...metadata }, headers: machine, label: name });
	}
	const code = await create(t, browser, { redirect_uris: [redirectURI], metadata: { backchannel_token_delivery_mode: "push" } });
	await t.call("adminUpdateOAuthClient", { headers: browser.session, body: { client_id: code.client_id, update: { grant_types: [cibaGrant], response_types: [] } } });
	const limited = await agency(t, browser, {}, { ...poll, authorization_details_types: ["account"] });
	await start(app, limited, { authorization_details: JSON.stringify([payment]) }, { label: "type that is not registered" });
	await start(app, limited, { authorization_details: '[{"type":"account"}]' }, { label: "type that is registered" });
});

scenario("ciba", "details, actors and refresh tokens", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const grants = { grant_types: [cibaGrant, "refresh_token"] };
	const client = await agency(t, browser, grants);
	const agent = await agency(t, browser, { client_name: "Agent", ...grants });
	const scope = "openid offline_access items:read";
	const run = async (label: string, who: any, form: Params, narrowed: Params = {}) => {
		const { id, message } = await begin(t, app, who, { scope, ...form });
		await approve(t, browser, message.url);
		const { body } = t.status(await collect(app, who, id, label, narrowed), 200);
		await introspect(app, who, body.access_token, label);
		return body;
	};
	const plain = await run("neither", client, { resource: [api, files] }, { resource: api });
	const renewed = t.status(await token(app, client, { grant_type: "refresh_token", refresh_token: plain.refresh_token, resource: files }, { label: "refresh for the other resource" }), 200).body;
	await token(app, client, { grant_type: "refresh_token", refresh_token: plain.refresh_token }, { label: "refresh again" });
	await introspect(app, client, renewed.access_token, "after the reuse");
	const details = JSON.stringify([payment, { type: "account", identifier: "a-1" }]);
	await run("details in a JWT", client, { resource: api, authorization_details: details });
	await run("details in an opaque token", client, { authorization_details: details });
	await run("details for another resource", client, { resource: [api, files], authorization_details: details }, { resource: files });
	await run("actor in a JWT", agent, { resource: api });
	await run("actor in an opaque token", agent, {});
	for (const client_name of ["Nameless", "Stranger"]) await start(app, await agency(t, browser, { client_name }), {}, { label: client_name });
});

scenario("ciba", "withdrawn consent", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const client = await agency(t, browser);
	const { id, message } = await begin(t, app, client);
	await approve(t, browser, message.url);
	const consent = await t.db.row("oauthConsent", { clientId: client.client_id });
	t.status(await browser.request("/oauth2/update-consent", { json: { id: consent.id, update: { scopes: ["openid"] } } }), 200);
	await collect(app, client, id, "narrowed");
	t.status(await browser.request("/oauth2/delete-consent", { json: { id: consent.id } }), 200);
	await collect(app, client, id, "deleted");
	const again = await begin(t, app, client);
	await approve(t, browser, again.message.url);
	t.status(await collect(app, client, id, "given again"), 200);
	await t.db.update("cibaRequest", { status: "approved", approvedViaConsent: null }, { status: "approved" });
	await t.db.delete("oauthConsent", { clientId: client.client_id });
	t.status(await collect(app, client, again.id, "approved without a consent"), 200);
});

scenario("ciba", "proofs", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const client = await agency(t, browser);
	const { id, message } = await begin(t, app, client);
	await approve(t, browser, message.url);
	const key = await proofKey();
	await collect(app, client, id, "proof for another endpoint", {}, { dpop: await key.proof(t, "POST", `${origin}/api/auth/oauth2/introspect`) });
	const { body } = t.status(await collect(app, client, id, "bound", {}, { dpop: await key.proof(t, "POST", `${origin}/api/auth/oauth2/token`) }), 200);
	await introspect(app, client, body.access_token);
});

scenario("ciba", "pings", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	let status = 204;
	t.world.on("client.example.com", () => ({ status, ...(status === 302 && { headers: { location: "https://client.example.com/elsewhere" } }) }));
	t.world.on(internalHost, () => ({ status: 204 }));
	const client = await agency(t, browser, {}, pingAt("https://client.example.com/ciba"));
	const run = async (label: string, who: any, accept = true) => {
		const { id, message } = await begin(t, app, who, { client_notification_token: "client-token.123" });
		await answer(browser, await open(t, browser, message.url), accept, {}, label);
		await collect(app, who, id, label);
	};
	await start(app, client, {}, { label: "no token" });
	await run("approved", client);
	await run("denied", client, false);
	for (status of [302, 500]) await run(`answered with ${status}`, client);
	await run("internal address", await agency(t, browser, {}, pingAt(`https://${internalHost}/ciba`)));
	await run("no address", await agency(t, browser, {}, pingAt("https://nowhere.example.com/ciba")));
	await run("poll client", await agency(t, browser));
	// The rules hold for what is stored, too.
	const { id, message } = await begin(t, app, client, { client_notification_token: "client-token.123" });
	await t.db.update("cibaRequest", { clientNotificationEndpoint: "https://10.0.0.5/ciba" }, { id: message.requestId });
	await approve(t, browser, message.url);
	await collect(app, client, id, "stored address");
});

scenario("ciba-own-page", "approve on a page of the application", async (t) => {
	const browser = t.browser();
	const { user } = await t.signUp(browser);
	const app = t.browser();
	const client = await agency(t, browser);
	const ask = (form: Params = {}) => begin(t, app, client, { login_hint: "ada", ...form });
	const call = (name: string, body: Record<string, unknown>) => t.call(name, { body: { userId: user.id, ...body } });

	const { id, message } = await ask({ resource: api, binding_message: "Code 52", acr_values: "0" });
	const { requestId } = message;
	await browser.open(`/oauth2/authorize?ciba_request_id=${requestId}`, { label: "not on the pages of the provider" });
	await call("getCibaRequest", { requestId });
	await call("getCibaRequest", { requestId, userId: "somebody-else" });
	await call("getCibaRequest", { requestId: "unknown" });
	const approved = { requestId, decision: "approved" };
	const wrong: Record<string, unknown>[] = [
		{ ...approved, userId: "somebody-else" },
		{ ...approved, scopes: ["openid", "email"] },
		{ ...approved, scopes: ["profile"] },
		{ ...approved, acr: strong },
		{ ...approved, authorizationDetails: [payment] },
		{ ...approved, decision: "maybe" },
		{ ...approved, requestId: "" },
	];
	for (const body of wrong) await call("completeCibaRequest", body);
	await collect(app, client, id, "pending");
	await call("completeCibaRequest", { ...approved, scopes: ["openid"], amr: ["hwk", "face"] });
	await call("completeCibaRequest", { ...approved, scopes: ["profile"] });
	await call("getCibaRequest", { requestId });
	t.status(await collect(app, client, id, "approved"), 200);

	const denied = await ask();
	await call("completeCibaRequest", { requestId: denied.message.requestId, decision: "denied" });
	await collect(app, client, denied.id, "denied");
	const late = await ask({ requested_expiry: "9999" });
	await t.advance("61s");
	await call("getCibaRequest", { requestId: late.message.requestId });
	await call("completeCibaRequest", { requestId: late.message.requestId, decision: "approved" });
	await collect(app, client, late.id, "expired");
	await start(app, client, { login_hint: "ada", authorization_details: JSON.stringify([payment]) }, { label: "details" });
	await start(app, client, { login_hint: "nobody" }, { label: "unknown user" });
});

scenario("ciba-documents", "clients with documents", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const base = "https://client.example.net";
	const documents = new Map<string, Record<string, unknown>>();
	t.world.on("client.example.net", ({ url }) => (documents.has(url.href) ? { json: documents.get(url.href) } : undefined));
	const visit = async (name: string, label: string, members?: Record<string, unknown>) => {
		const client_id = `${base}/${name}`;
		if (members) documents.set(client_id, { client_id, client_name: "Client", redirect_uris: [`${base}/callback`], ...members });
		await browser.open(`/oauth2/authorize?${new URLSearchParams({ response_type: "code", client_id, redirect_uri: `${base}/callback`, scope: "openid", state: label, code_challenge: challenge, code_challenge_method: "S256" })}`, { label });
		t.observe(`${label}: stored`, await t.db.row("oauthClient", { clientId: client_id }));
	};
	// None of these counts for the limits.
	for (const id of ["https://blocked.example.net/a", "https://blocked.example.net/b", "https://10.0.0.1/c", "https://client.example.net/%2e/d", "https://user@client.example.net/e"]) {
		await browser.request(`/oauth2/public-client?client_id=${encodeURIComponent(id)}`, { label: id });
	}
	const members = { frontchannel_logout_uri: `${base}/logout`, frontchannel_logout_session_required: true, require_pushed_authorization_requests: true, id_token_signed_response_alg: "EdDSA", post_logout_redirect_uris: [`${base}/bye`] };
	await visit("full.json", "all members", { ...members, ...poll, authorization_details_types: ["payment"], unknown_member: "x" });
	await visit("full.json", "fewer members", {});
	await visit("wrong.json", "wrong mode", { grant_types: [cibaGrant, "authorization_code"], backchannel_token_delivery_mode: "ping" });
	await visit("full.json", "too many for the origin");
	await t.advance("61s");
	await visit("alg.json", "unknown algorithm", { id_token_signed_response_alg: "none" });
	await visit("front.json", "logout elsewhere", { frontchannel_logout_uri: "https://elsewhere.example.net/logout" });
	await visit("bye.json", "after the logout", { post_logout_redirect_uris: [`${base}/bye`] });
});

// Token exchange.

const serverOf = (resources: string[], body: Record<string, unknown> = {}) => ({ client_name: "Server", grant_types: [exchangeGrant, "client_credentials"], scope: "items:read items:write", client_credentials_scopes: ["items:read"], resources, ...body });
const appOf = (resources: string[], body: Record<string, unknown> = {}) => ({ client_name: "App", grant_types: ["authorization_code", exchangeGrant], redirect_uris: [redirectURI], scope: "openid items:read items:write", resources, ...body });

/** Gets a user's token for a client, by default for the tools. */
async function userToken(t: Context, browser: Browser, app: Browser, client: any, change: Params = {}, headers?: Record<string, string>): Promise<string> {
	const resource = "resource" in change ? change.resource : tools;
	const query = pairs({ response_type: "code", client_id: client.client_id, redirect_uri: redirectURI, scope: "openid items:read", state: "s", code_challenge: challenge, code_challenge_method: "S256", ...change, resource });
	const { location } = await browser.open(`/oauth2/authorize?${new URLSearchParams(query)}`);
	const code = new URL(location!, origin).searchParams.get("code");
	t.check(code, `a code, got ${location}`);
	return t.status(await token(app, client, { grant_type: "authorization_code", code: code!, redirect_uri: redirectURI, code_verifier: verifier }, { headers }), 200).body.access_token;
}

const exchange = (app: Browser, client: any, subject_token: string, change: Params = {}, more?: More) =>
	token(app, client, { grant_type: exchangeGrant, subject_token, subject_token_type: accessTokenType, resource: api, ...change }, more);

async function actorOf(t: Context, app: Browser, client: any, headers?: Record<string, string>): Promise<Params> {
	const { access_token } = t.status(await token(app, client, { grant_type: "client_credentials", scope: "items:read", resource: api }, { headers }), 200).body;
	return { actor_token: access_token, actor_token_type: accessTokenType };
}

const exchanges = async (t: Context) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const agent = await create(t, browser, { client_name: "Agent", redirect_uris: [redirectURI], scope: "openid items:read items:write offline_access", resources: [tools] });
	const server = await create(t, browser, serverOf([tools, api]));
	return { browser, app, agent, server, subject: await userToken(t, browser, app, agent) };
};

for (const config of ["oauth-exchange", "oauth-exchange-opaque"]) {
	scenario(config, "exchange for another resource", async (t) => {
		const { browser, app, agent, server, subject } = await exchanges(t);
		const issued = t.status(await exchange(app, server, subject, {}, { label: "exchange" }), 200).body;
		await introspect(app, server, issued.access_token);
		await exchange(app, server, subject, { scope: "items:read items:read", resource: undefined, audience: api }, { label: "audience and scope" });
		await exchange(app, server, subject, { scope: " " }, { label: "blank scope" });
		const both = await create(t, browser, serverOf([tools, api, files], { client_name: "Both", scope: "items:read" }));
		const wide = await userToken(t, browser, app, agent, { scope: "openid items:read items:write offline_access" });
		await exchange(app, both, wide, { resource: [api, files] }, { label: "two resources" });

		const strangers = {
			"not for its API": await create(t, browser, serverOf([api], { client_name: "Stranger" })),
			"without consent": await create(t, browser, serverOf([tools, api], { client_name: "Careful", skip_consent: undefined })),
			"refused by the application": await create(t, browser, serverOf([tools, api], { client_name: "Refused" })),
			"without the grant": await create(t, browser, serverOf([tools, api], { client_name: "Machine", grant_types: ["client_credentials"] })),
		};
		for (const [label, client] of Object.entries(strangers)) await exchange(app, client, subject, {}, { label });
		const wrong: Record<string, Params> = {
			"no token": { subject_token: undefined },
			"no type": { subject_token_type: undefined },
			"another type": { subject_token_type: "urn:ietf:params:oauth:token-type:id_token" },
			"asks for another type": { requested_token_type: "urn:ietf:params:oauth:token-type:jwt" },
			"asks for this type": { requested_token_type: accessTokenType },
			"no target": { resource: undefined },
			"malformed target": { resource: "x" },
			"unknown target": { resource: "https://unknown.example.com" },
			"target of others": { resource: files },
			"UserInfo endpoint": { audience: `${origin}/api/auth/oauth2/userinfo` },
			"wider scope": { scope: "items:write" },
			"scope of a sign-in": { scope: "openid" },
			"scope the client does not have": { scope: "email" },
			garbage: { subject_token: "garbage" },
			"other signature": { subject_token: `${subject.slice(0, -8)}AAAAAAAA` },
			"type of an actor": { actor_token_type: accessTokenType },
			"actor without a type": { actor_token: subject },
			"actor of another type": { actor_token: subject, actor_token_type: "x" },
			"actor of another client": { actor_token: subject, actor_token_type: accessTokenType },
			"token twice": { subject_token: [subject, subject] },
		};
		for (const [label, change] of Object.entries(wrong)) await exchange(app, server, subject, change, { label });
		await exchange(app, server, (await actorOf(t, app, server)).actor_token as string, {}, { label: "token without a user" });
		await exchange(app, { ...server, client_secret: "wrong" }, subject, { audience: "x" }, { label: "wrong secret" });

		await post(app, "/oauth2/revoke", server, { token: issued.access_token });
		await introspect(app, server, issued.access_token, "after the revocation");
		await browser.request("/sign-out", { json: {} });
		await exchange(app, server, subject, {}, { label: "after the sign-out" });
	});
	scenario(config, "tokens of the client itself", async (t) => {
		const { browser, app } = await exchanges(t);
		const own = await create(t, browser, appOf([tools, api]));
		const key = await proofKey();
		const proof = async (k = key) => ({ dpop: await k.proof(t, "POST", `${origin}/api/auth/oauth2/token`) });
		for (const resource of [tools, undefined]) {
			const bearer = await userToken(t, browser, app, own, { resource });
			await exchange(app, own, bearer, {}, { label: "bearer token" });
			await exchange(app, own, bearer, {}, { label: "bound on the way", headers: await proof() });
			const bound = await userToken(t, browser, app, own, { resource }, await proof());
			await exchange(app, own, bound, {}, { label: "no proof" });
			await exchange(app, own, bound, {}, { label: "another key", headers: await proof(await proofKey()) });
			const { access_token } = t.status(await exchange(app, own, bound, {}, { label: "proof", headers: await proof() }), 200).body;
			await introspect(app, own, access_token);
		}
		const open = await create(t, browser, appOf([tools, api], { client_name: "Public", token_endpoint_auth_method: "none" }));
		const bound = await userToken(t, browser, app, open, {}, await proof());
		await exchange(app, open, bound, {}, { label: "public client", headers: await proof() });
		await exchange(app, open, bound, {}, { label: "public client without a proof" });
		await exchange(app, open, bound, { actor_token: bound, actor_token_type: accessTokenType }, { label: "public client with an actor", headers: await proof() });
		await exchange(app, open, await userToken(t, browser, app, open), {}, { label: "public client with a bearer token", headers: await proof() });
	});
}

for (const config of ["oauth-exchange", "oauth-exchange-pairwise", "oauth-exchange-opaque"]) {
	scenario(config, "actors", async (t) => {
		const { browser, app, server, subject } = await exchanges(t);
		const eve = t.browser();
		await t.signUp(eve, "eve@example.com", "Eve");
		const subjects = config === "oauth-exchange-pairwise" ? { subject_type: "pairwise" } : {};
		const next = await create(t, browser, serverOf([api, files], { client_name: "Next", redirect_uris: ["https://next.example.com/callback"], grant_types: [exchangeGrant, "client_credentials", "authorization_code"], ...subjects }));
		const service = await create(t, browser, appOf([tools, api], { client_name: "Service", ...subjects }));
		const own = await actorOf(t, app, server);
		// These come first, since a token ends with its subject and a slow server shows it.
		const key = await proofKey();
		const bound = await actorOf(t, app, server, { dpop: await key.proof(t, "POST", `${origin}/api/auth/oauth2/token`) });
		await exchange(app, server, subject, bound, { label: "actor without its proof" });
		await exchange(app, server, subject, bound, { label: "actor with its proof", headers: { dpop: await key.proof(t, "POST", `${origin}/api/auth/oauth2/token`) } });

		const first = t.status(await exchange(app, server, subject, own, { label: "service" }), 200).body.access_token;
		await introspect(app, server, first);
		const chained = await exchange(app, next, first, { ...(await actorOf(t, app, next)), resource: files }, { label: "chain" });
		if (chained.status === 200) await introspect(app, next, chained.body.access_token);
		await exchange(app, next, first, { resource: files }, { label: "without a new actor" });
		await exchange(app, server, subject, { ...own, actor_token: first }, { label: "delegated token as the actor" });

		const theirs = { actor_token: await userToken(t, eve, app, service), actor_token_type: accessTokenType };
		const person = t.status(await exchange(app, service, subject, theirs, { label: "person" }), 200).body.access_token;
		await introspect(app, service, person);
		await exchange(app, service, subject, { ...theirs, actor_token: await userToken(t, browser, app, service) }, { label: "the user himself" });

		// Whom the token allows to act.
		const eveId = (await t.db.row("user", { email: "eve@example.com" })).id;
		const allowed: [string, unknown][] = [
			["the service", { client_id: server.client_id, sub_profile: "service" }],
			["the service and the issuer", { sub: server.client_id, iss: `${origin}/api/auth` }],
			["a person", { sub: eveId }],
			["a person who is a service", { sub: eveId, sub_profile: "service" }],
			["nobody", {}],
			["a member that nobody knows", { sub: server.client_id, email: "x" }],
			["no object", "x"],
		];
		for (const [name, may_act] of allowed) {
			const agent = await create(t, browser, { client_name: name, redirect_uris: [redirectURI], scope: "openid items:read", resources: [tools], metadata: { may_act }, ...subjects });
			const theirSubject = await userToken(t, browser, app, agent);
			await introspect(app, agent, theirSubject, name);
			await exchange(app, server, theirSubject, own, { label: `${name}: service` });
			await exchange(app, service, theirSubject, theirs, { label: `${name}: person` });
			await exchange(app, server, theirSubject, {}, { label: `${name}: nobody` });
		}
	});
}

// An MCP server with opaque tokens.

scenario("mcp-records", "tokens that end", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const resource = `${api}/mcp`;
	const client = await create(t, browser, { redirect_uris: [redirectURI], scope: "openid tools:call", subject_type: "pairwise" });
	const call = (path: string, authorization: string, label: string, headers: Record<string, string> = {}) => app.root(path, { method: "POST", json: { jsonrpc: "2.0", id: 1, method: "tools/list" }, headers: { ...machine, authorization, ...headers }, label });
	const scope = "openid tools:call";
	const first = await userToken(t, browser, app, client, { resource, scope });
	const second = await userToken(t, browser, app, client, { resource, scope });
	for (const path of ["/mcp", "/mcp/tools", "/mcp/admin"]) await call(path, `Bearer ${first}`, path);
	await call("/mcp", "Bearer unknown", "unknown token");
	await call("/mcp", `Bearer ${(await userToken(t, browser, app, client, { resource: undefined, scope }))}`, "token for no resource");
	await post(app, "/oauth2/revoke", client, { token: first });
	await call("/mcp", `Bearer ${first}`, "revoked");
	await t.db.update("oauthClient", { disabled: true }, { clientId: client.client_id });
	await call("/mcp", `Bearer ${second}`, "client is disabled");
	await t.db.update("oauthClient", { disabled: false }, { clientId: client.client_id });
	t.status(await call("/mcp", `Bearer ${second}`, "client is back"), 200);

	const key = await proofKey();
	const at = async (nonce?: string) => ({ dpop: await key.proof(t, "POST", `${origin}/api/auth/oauth2/token`, { nonce }) });
	const challenged = await token(app, client, { grant_type: "authorization_code" }, { headers: await at(), label: "no nonce" });
	const nonce = challenged.headers.get("dpop-nonce")!;
	const bound = await userToken(t, browser, app, client, { resource, scope }, await at(nonce));
	const show = async (label: string, nonce?: string) => call("/mcp", `DPoP ${bound}`, label, { dpop: await key.proof(t, "POST", `${origin}/mcp`, { nonce, accessToken: bound }) });
	const refused = await show("proof without a nonce");
	await show("proof with a nonce", refused.headers.get("dpop-nonce")!);
	await show("nonce of the token endpoint", nonce);
	await call("/mcp", `DPoP ${bound}`, "no proof");
	await browser.request("/sign-out", { json: {} });
	await call("/mcp", `Bearer ${second}`, "signed out");
});

interop("ciba", "requests of one server at the other", async (t) => {
	const browser = t.first.browser();
	await t.signUp(browser);
	const elsewhere = t.second.take(browser);
	const [here, there] = [t.first.browser(), t.second.browser()];
	t.world.on("client.example.com", ({ headers, body }) => ({ status: headers.authorization === "Bearer client-token.123" && body?.auth_req_id ? 204 : 400 }));
	const client = await agency(t, browser, { client_name: "Agent" }, pingAt("https://client.example.com/ciba"));
	for (const accept of [true, false]) {
		const { id, message } = await begin(t, here, client, { client_notification_token: "client-token.123", resource: api });
		const page = await open(t, elsewhere, message.url);
		t.status(await answer(browser, page, accept), 200); // the first server pings with what it has stored
		const { status, body } = await collect(there, client, id, accept ? "approved" : "denied");
		t.check(accept ? status === 200 && (decodeJwt(body.access_token).act as any).sub === client.client_id : body.error === "access_denied", JSON.stringify(body));
	}
	const { id, message } = await begin(t, here, client, { client_notification_token: "client-token.123", resource: api, authorization_details: JSON.stringify([payment]) });
	const other = t.second.take(browser);
	await answer(other, await open(t, browser, message.url), true);
	const { body } = t.status(await collect(here, client, id, "details"), 200);
	t.check(body.authorization_details?.[0]?.amount?.value === "123.50", "the details");
});

interop("oauth-exchange-pairwise", "tokens and actors", async (t) => {
	const browser = t.first.browser();
	await t.signUp(browser);
	const [here, there] = [t.first.browser(), t.second.browser()];
	const agent = await create(t, browser, { client_name: "Agent", redirect_uris: [redirectURI], scope: "openid items:read", resources: [tools], subject_type: "pairwise" });
	const server = await create(t, browser, serverOf([tools, api]));
	const next = await create(t, browser, serverOf([api, files], { client_name: "Next" }));
	const subject = await userToken(t, browser, here, agent);
	const first = t.status(await exchange(there, server, subject, await actorOf(t, here, server)), 200).body.access_token;
	const second = t.status(await exchange(here, next, first, { ...(await actorOf(t, there, next)), resource: files }), 200).body.access_token;
	const { act } = t.status(await introspect(there, next, second), 200).body;
	t.check(act.sub === next.client_id && act.act.sub === server.client_id, "both actors");
});
