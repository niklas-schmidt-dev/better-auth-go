import { createHash, createPrivateKey, generateKeyPairSync, randomUUID } from "node:crypto";
import { calculateJwkThumbprint, exportJWK, SignJWT } from "jose";
import type { Browser } from "../src/browser.ts";
import { type Context, interop, password, scenario } from "../src/scenario.ts";

const redirectURI = "https://client.example.com/callback";
const verifier = "verifier-0123456789-0123456789-0123456789-abc";
const challenge = createHash("sha256").update(verifier).digest("base64url");
const machine = { origin: null, "sec-fetch-site": null, "sec-fetch-mode": null, "sec-fetch-dest": null };
const api = "https://api.example.com";
const files = "https://files.example.com";
type Params = Record<string, string | string[] | undefined>;

const basic = (client: any) => ({ ...machine, authorization: `Basic ${Buffer.from(`${client.client_id}:${client.client_secret}`).toString("base64")}` });
const pairs = (all: Params): any => Object.entries(all).flatMap(([name, v]) => (v === undefined ? [] : [v].flat().map((v) => [name, v] as [string, string])));

for (const config of ["oauth-nonces", "oauth-grants", "oauth-formats"]) {
	scenario(config, "discovery documents", async (t) => {
		await t.browser().request("/.well-known/openid-configuration");
		t.observe("structure", await t.db.structure());
	});
}

async function register(t: Context, metadata: Record<string, unknown> = {}): Promise<any> {
	const reply = await t.browser().request("/oauth2/register", { json: { client_name: "Test Client", redirect_uris: [redirectURI], ...metadata }, headers: machine });
	return t.status(reply, 201).body;
}

const post = (app: Browser, path: string, client: any, form: Params, { label, headers }: { label?: string; headers?: Record<string, string> } = {}) =>
	app.request(path, { form: pairs(client.client_secret ? form : { client_id: client.client_id, ...form }), headers: { ...(client.client_secret ? basic(client) : machine), ...headers }, label });
const token = (app: Browser, client: any, form: Params, more?: { label?: string; headers?: Record<string, string> }) => post(app, "/oauth2/token", client, form, more);
const refresh = (app: Browser, client: any, refresh_token: string, more: { label?: string; headers?: Record<string, string>; form?: Params } = {}) =>
	token(app, client, { grant_type: "refresh_token", refresh_token, ...more.form }, more);
const revoke = (app: Browser, client: any, value: string, label?: string, hint?: string) => post(app, "/oauth2/revoke", client, { token: value, token_type_hint: hint }, { label });
const introspect = (app: Browser, client: any, value: string, label?: string, hint?: string) => post(app, "/oauth2/introspect", client, { token: value, token_type_hint: hint }, { label });
const userInfo = (app: Browser, value: string, label?: string) => app.request("/oauth2/userinfo", { headers: { ...machine, authorization: `Bearer ${value}` }, label });

/** Runs the authorization request of a user who is signed in, and accepts the consent if asked. */
async function authorize(t: Context, browser: Browser, client: any, change: Params = {}): Promise<string> {
	const all = pairs({ response_type: "code", client_id: client.client_id, redirect_uri: redirectURI, scope: "openid offline_access", state: "s", code_challenge: challenge, code_challenge_method: "S256", ...change });
	let { location } = await browser.open(`/oauth2/authorize?${new URLSearchParams(all)}`);
	if (location?.includes("/consent?")) location = t.status(await browser.request("/oauth2/consent", { json: { accept: true, oauth_query: new URL(location, "http://localhost:3000").search.slice(1) } }), 200).body.url;
	const code = new URL(location!, "http://localhost:3000").searchParams.get("code");
	t.check(code, `a code, got ${location}`);
	return code!;
}

const redeem = (app: Browser, client: any, code: string, more: { label?: string; headers?: Record<string, string>; form?: Params } = {}) =>
	token(app, client, { grant_type: "authorization_code", code, redirect_uri: redirectURI, code_verifier: verifier, ...more.form }, more);
const grant = async (t: Context, browser: Browser, app: Browser, client: any, change: Params = {}) => t.status(await redeem(app, client, await authorize(t, browser, client, change)), 200).body;

/** A key for DPoP proofs. */
async function proofKey() {
	const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
	const jwk = await exportJWK(publicKey);
	return {
		thumbprint: await calculateJwkThumbprint(jwk),
		proof: async (t: Context, method: string, path: string, { nonce, accessToken }: { nonce?: string; accessToken?: string } = {}) =>
			new SignJWT({ htm: method, htu: `${t.baseURL}${t.basePath}${path}`, jti: randomUUID(), iat: Math.floor(t.now() / 1000), nonce, ath: accessToken && createHash("sha256").update(accessToken).digest("base64url") })
				.setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk })
				.sign(createPrivateKey(privateKey.export({ format: "pem", type: "pkcs8" }) as string)),
	};
}

scenario("oauth-nonces", "token endpoint and UserInfo", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const client = await register(t);
	const key = await proofKey();
	const code = await authorize(t, browser, client);
	const at = async (nonce?: string) => ({ dpop: await key.proof(t, "POST", "/oauth2/token", { nonce }) });
	await redeem(app, client, code, { headers: await at("not.a-nonce"), label: "wrong nonce" });
	const refused = await redeem(app, client, code, { headers: await at(), label: "no nonce" });
	const nonce = refused.headers.get("dpop-nonce")!;
	const tokens = t.status(await redeem(app, client, code, { headers: await at(nonce), label: "with the nonce" }), 200).body;
	await refresh(app, client, tokens.refresh_token, { headers: await at(), label: "refresh without a nonce" });
	const next = t.status(await refresh(app, client, tokens.refresh_token, { headers: await at(nonce), label: "refresh" }), 200).body;

	const show = async (label: string, options: { nonce?: string; scheme?: string; proof?: boolean } = {}) =>
		app.request("/oauth2/userinfo", {
			headers: { ...machine, authorization: `${options.scheme ?? "DPoP"} ${next.access_token}`, ...(options.proof === false ? {} : { dpop: await key.proof(t, "GET", "/oauth2/userinfo", { nonce: options.nonce, accessToken: next.access_token }) }) },
			label,
		});
	const challenged = await show("userinfo without a nonce");
	await show("userinfo", { nonce: challenged.headers.get("dpop-nonce")! });
	await show("userinfo without a proof", { proof: false });
	await show("userinfo as bearer", { scheme: "Bearer", nonce });
	await t.advance("62s");
	await show("userinfo with an old nonce", { nonce });
	await refresh(app, client, next.refresh_token, { headers: await at(nonce), label: "refresh with an old nonce" });
	await introspect(app, client, next.access_token);
});

scenario("oauth-nonces", "bearer tokens need none", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const client = await register(t);
	const tokens = await grant(t, browser, app, client);
	await userInfo(app, tokens.access_token);
	const code = await authorize(t, browser, client, { resource: api });
	await redeem(app, client, code, { label: "a resource that wants a proof" });
	await redeem(app, client, code, { headers: { dpop: "garbage" }, label: "garbage" });
});

scenario("oauth-grants", "revoked tokens", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const client = await register(t);
	const other = await register(t, { client_name: "Other" });
	const open = await register(t, { client_name: "Public", token_endpoint_auth_method: "none" });
	const kept = await grant(t, browser, app, client, { resource: api });

	const jwt = await grant(t, browser, app, client, { scope: "openid", resource: api });
	await introspect(app, client, jwt.access_token, "a JWT");
	await revoke(app, other, jwt.access_token, "JWT of another client");
	await revoke(app, open, jwt.access_token, "JWT of another client, public client");
	await revoke(app, client, jwt.access_token, "JWT");
	await revoke(app, client, jwt.access_token, "JWT again");
	await introspect(app, client, jwt.access_token, "the JWT afterwards");
	await userInfo(app, jwt.access_token);

	const opaque = await grant(t, browser, app, client, { scope: "openid" });
	await revoke(app, other, opaque.access_token, "opaque token of another client");
	await revoke(app, client, opaque.access_token, "opaque token, wrong hint", "refresh_token");
	await userInfo(app, opaque.access_token);

	for (const resource of [api, undefined]) {
		const first = await grant(t, browser, app, client, { resource });
		const second = t.status(await refresh(app, client, first.refresh_token), 200).body;
		await revoke(app, other, second.refresh_token, "refresh token of another client");
		await revoke(app, client, second.refresh_token, "refresh token", "access_token");
		for (const value of [first.access_token, second.access_token, second.refresh_token]) await introspect(app, client, value, "after the revocation");
		await refresh(app, client, second.refresh_token, { label: "refresh after the revocation" });
		await revoke(app, client, second.refresh_token, "refresh token again");
	}
	await revoke(app, client, "unknown", "unknown token");
	await revoke(app, client, "a.b.c", "looks like a JWT");
	await introspect(app, client, kept.access_token, "another grant");
	await refresh(app, client, kept.refresh_token, { label: "another grant goes on" });
});

scenario("oauth-grants", "codes and refresh tokens used twice", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const client = await register(t);
	const other = await register(t, { client_name: "Other" });
	const kept = await grant(t, browser, app, client);
	const code = await authorize(t, browser, client, { resource: api });
	const first = t.status(await redeem(app, client, code), 200).body;
	const second = t.status(await refresh(app, client, first.refresh_token), 200).body;
	await redeem(app, other, code, { label: "code used by another client" });
	await redeem(app, client, code, { form: { code_verifier: `${verifier}x` }, label: "code used with another verifier" });
	await introspect(app, client, second.access_token, "nothing has happened");
	await redeem(app, client, code, { label: "code used twice" });
	await introspect(app, client, first.access_token, "first token");
	await introspect(app, client, second.access_token, "second token");
	await refresh(app, client, second.refresh_token, { label: "refresh after the code was used twice" });

	const third = await grant(t, browser, app, client);
	const fourth = t.status(await refresh(app, client, third.refresh_token), 200).body;
	await refresh(app, client, third.refresh_token, { label: "refresh token used twice" });
	await refresh(app, client, fourth.refresh_token, { label: "its successor" });
	await userInfo(app, fourth.access_token);
	const fifth = await grant(t, browser, app, client);
	t.status(await refresh(app, client, fifth.refresh_token), 200);
	await revoke(app, client, fifth.refresh_token, "used refresh token revoked");
	await userInfo(app, kept.access_token, "another grant");
	await refresh(app, client, kept.refresh_token, { label: "another grant goes on" });
});

scenario("oauth-grants", "password reset", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const eve = t.browser();
	await t.signUp(eve, "eve@example.com", "Eve");
	const app = t.browser();
	const client = await register(t);
	const jwt = await grant(t, browser, app, client, { resource: api });
	const opaque = await grant(t, browser, app, client);
	const hers = await grant(t, eve, app, client);
	await browser.request("/sign-out", { json: {} });
	await browser.request("/request-password-reset", { json: { email: "ada@example.com", redirectTo: "/reset" } });
	const mail = await t.mail("reset-password");
	await t.browser().request("/reset-password", { json: { newPassword: `${password}-new`, token: mail.token } });
	for (const [label, tokens] of Object.entries({ jwt, opaque, hers })) {
		await introspect(app, client, tokens.access_token, `${label}: access token`);
		await refresh(app, client, tokens.refresh_token, { label: `${label}: refresh` });
	}
});

scenario("oauth-grants", "consent", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const client = await register(t);
	const other = await register(t, { client_name: "Other" });
	const jwt = await grant(t, browser, app, client, { resource: api });
	const opaque = await grant(t, browser, app, client, { scope: "openid" });
	const kept = await grant(t, browser, app, other);
	const pending = await authorize(t, browser, client);
	const consents = (await browser.request("/oauth2/get-consents")).body;
	const consent = consents.find((c: any) => c.clientId === client.client_id);
	await browser.request("/oauth2/update-consent", { json: { id: consent.id, update: { scopes: ["openid"] } } });
	await redeem(app, client, pending, { label: "code after the consent was narrowed" });
	t.status(await browser.request("/oauth2/delete-consent", { json: { id: consent.id } }), 200);
	await redeem(app, client, pending, { label: "code after the consent was deleted" });
	for (const [label, tokens] of Object.entries({ jwt, opaque, kept })) await introspect(app, client === tokens ? client : label === "kept" ? other : client, tokens.access_token, label);
	await refresh(app, client, jwt.refresh_token, { label: "refresh" });
	await refresh(app, other, kept.refresh_token, { label: "refresh of another client" });
});

scenario("oauth-grants", "refused before tokens are issued", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const client = await register(t, { client_name: "Refused" });
	const code = await authorize(t, browser, client);
	await redeem(app, client, code, { form: { code_verifier: "wrong-verifier-0123456789-0123456789-0123456" }, label: "wrong verifier" });
	await redeem(app, client, code, { label: "refused" });
	await redeem(app, client, code, { label: "again" });
});

scenario("oauth-formats", "formats, lifetimes and subjects", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const client = await register(t, { subject_type: "pairwise", id_token_signed_response_alg: "ES256" });
	const plain = await register(t);
	for (const [label, who, change] of [
		["opaque resource", client, { resource: files }],
		["JWT", client, { resource: api }],
		["JWT for a public subject", plain, { resource: api }],
		["no resource", client, {}],
		["longer than allowed", client, { scope: "openid items:write", resource: api }],
		["no usable lifetime", plain, { scope: "openid items:read" }],
	] as [string, any, Params][]) {
		const tokens = await grant(t, browser, app, who, change);
		await introspect(app, who, tokens.access_token, `${label}: introspection`);
		await userInfo(app, tokens.access_token, `${label}: userinfo`);
		if (tokens.refresh_token) await introspect(app, who, t.status(await refresh(app, who, tokens.refresh_token, { label: `${label}: refresh` }), 200).body.access_token, `${label}: refreshed`);
	}
	const { location } = await browser.open(
		`/oauth2/authorize?${new URLSearchParams(pairs({ response_type: "code", client_id: client.client_id, redirect_uri: redirectURI, scope: "openid", state: "s", code_challenge: challenge, code_challenge_method: "S256", resource: [api, files] }))}`,
	);
	t.observe("mixed formats", location);
});

scenario("oauth-formats", "scopes of resources", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const headers = browser.session;
	const id = "https://other.example.com";
	const params = { identifier: id };
	await t.call("adminCreateOAuthResource", { headers, body: { identifier: id, allowedScopes: [] } });
	await t.call("adminCreateOAuthResource", { headers, body: { identifier: id, allowedScopes: null, accessTokenFormat: "opaque" } });
	await t.call("adminUpdateOAuthResource", { headers, params, body: { allowedScopes: [] } });
	await t.call("adminUpdateOAuthResource", { headers, params, body: { accessTokenFormat: "other" } });
	await t.call("adminUpdateOAuthResource", { headers, params, body: { allowedScopes: ["openid"], accessTokenFormat: "jwt" } });
	await t.call("adminUpdateOAuthResource", { headers, params, body: { name: "Renamed" } });
	await t.call("adminUpdateOAuthResource", { headers, params, body: { allowedScopes: null, accessTokenFormat: null } });
	await t.call("adminGetOAuthResource", { headers, params });
	await t.call("adminListOAuthResources", { headers });
	const client = await register(t);
	await grant(t, browser, t.browser(), client, { resource: id, scope: "openid email" });
});

scenario("oauth-formats", "parameters", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const client = await register(t);
	const tokens = await grant(t, browser, app, client);
	const code = { grant_type: "authorization_code", code: "x", redirect_uri: redirectURI, code_verifier: verifier };
	for (const [label, form] of Object.entries<Params>({
		"grant_type twice": { grant_type: ["authorization_code", "authorization_code"] },
		"code twice": { ...code, code: ["a", "b"] },
		"scope twice": { ...code, scope: ["openid", "openid"] },
		"unknown parameter twice": { ...code, extra: ["a", "b"] },
		"empty and a value": { ...code, code: ["", "x"] },
		"value and empty": { ...code, code: ["x", ""] },
		"no value": { ...code, code: "" },
		"no grant type": { grant_type: "" },
		"resource with a fragment": { ...code, resource: `${api}#x` },
		"relative resource": { ...code, resource: "/api" },
		"one bad resource": { ...code, resource: [api, "/api"] },
		"empty resource": { ...code, resource: "" },
		"client_id twice": { ...code, client_id: ["a", "b"] },
	}))
		await token(app, client, form, { label });
	for (const path of ["/oauth2/introspect", "/oauth2/revoke"]) {
		await post(app, path, client, { token: ["a", "b"] }, { label: `${path}: token twice` });
		await post(app, path, client, { token: "" }, { label: `${path}: no token` });
		await post(app, path, client, { token: tokens.access_token, token_type_hint: ["", "refresh_token"] }, { label: `${path}: hint` });
	}
	for (const authorization of ["Bearer", "Basic dXNlcjpwYXNz", tokens.access_token, "DPoP", "bearer unknown", "DPoP unknown"]) await app.request("/oauth2/userinfo", { headers: { ...machine, authorization }, label: `userinfo: ${authorization.split(" ")[0]?.length === 32 ? "no scheme" : authorization}` });
	const without = await grant(t, browser, app, client, { scope: "email" });
	await userInfo(app, without.access_token, "userinfo without openid");
	const empty = await grant(t, browser, app, client, { scope: "" });
	await introspect(app, client, empty.access_token, "token without scopes");
});

scenario("oauth-formats", "retried refresh", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const app = t.browser();
	const client = await register(t);
	const tokens = await grant(t, browser, app, client, { resource: api });
	const first = t.status(await refresh(app, client, tokens.refresh_token), 200).body;
	const again = t.status(await refresh(app, client, tokens.refresh_token, { label: "the same again" }), 200).body;
	t.check(first.access_token === again.access_token && first.refresh_token === again.refresh_token, "the same tokens");
	await refresh(app, client, tokens.refresh_token, { form: { scope: "openid" }, label: "another scope" });
	await t.advance("31s");
	await refresh(app, client, tokens.refresh_token, { label: "too late" });
	await refresh(app, client, first.refresh_token, { label: "the successor" });
});

// Two servers with one database, in both directions. The tokens are issued by the first
// and used up, revoked or read by the second.

interop("oauth-grants", "grants that end on the other server", async (t) => {
	const browser = t.first.browser();
	await t.signUp(browser);
	const [here, there] = [t.first.browser(), t.second.browser()];
	const client = await register(t);
	const ended = async (tokens: any) => {
		for (const app of [here, there]) t.check(!t.status(await introspect(app, client, tokens.access_token), 200).body.active, "the access token has ended");
		t.status(await refresh(here, client, tokens.refresh_token), 400);
	};
	for (const resource of [api, undefined]) {
		const revoked = await grant(t, browser, here, client, { resource });
		t.status(await revoke(there, client, revoked.refresh_token), 200);
		await ended(revoked);

		const code = await authorize(t, browser, client, { resource });
		const used = t.status(await redeem(here, client, code), 200).body;
		t.status(await redeem(there, client, code), 400);
		await ended(used);

		const rotated = await grant(t, browser, here, client, { resource });
		const next = t.status(await refresh(there, client, rotated.refresh_token), 200).body;
		t.status(await refresh(here, client, rotated.refresh_token), 400);
		await ended(next);
	}
	const alone = await grant(t, browser, here, client, { scope: "openid", resource: api });
	t.status(await revoke(there, client, alone.access_token), 200);
	t.check(!(await introspect(here, client, alone.access_token)).body.active, "the JWT has ended");
});

interop("oauth-formats", "subjects, formats and retried requests", async (t) => {
	const browser = t.first.browser();
	const { user } = await t.signUp(browser);
	const [here, there] = [t.first.browser(), t.second.browser()];
	const client = await register(t, { subject_type: "pairwise" });
	for (const resource of [api, files]) {
		const tokens = await grant(t, browser, here, client, { resource });
		const info = t.status(await userInfo(there, tokens.access_token), 200).body;
		const known = t.status(await introspect(there, client, tokens.access_token), 200).body;
		t.check(info.sub !== user.id && info.sub === known.sub && !("ba_sub" in known), "the pairwise subject");
		const first = t.status(await refresh(here, client, tokens.refresh_token), 200).body;
		const again = t.status(await refresh(there, client, tokens.refresh_token), 200).body;
		t.check(first.access_token === again.access_token && first.refresh_token === again.refresh_token, "the same answer");
	}
});

interop("oauth-nonces", "nonces for proofs", async (t) => {
	const browser = t.first.browser();
	await t.signUp(browser);
	const client = await register(t);
	const key = await proofKey();
	const code = await authorize(t, browser, client);
	const at = async (nonce?: string) => ({ dpop: await key.proof(t, "POST", "/oauth2/token", { nonce }) });
	const nonce = t.status(await redeem(t.first.browser(), client, code, { headers: await at() }), 400).headers.get("dpop-nonce")!;
	const tokens = t.status(await redeem(t.second.browser(), client, code, { headers: await at(nonce) }), 200).body;
	t.status(
		await t.first.browser().request("/oauth2/userinfo", { headers: { ...machine, authorization: `DPoP ${tokens.access_token}`, dpop: await key.proof(t, "GET", "/oauth2/userinfo", { nonce, accessToken: tokens.access_token }) } }),
		200,
	);
});
