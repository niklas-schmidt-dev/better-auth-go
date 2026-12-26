import type { Browser } from "../src/browser.ts";
import { type Context, interop, scenario } from "../src/scenario.ts";
import type { IdentityProvider } from "../src/world/oidc.ts";
import { SAMLIdentityProvider } from "../src/world/saml.ts";

// The client side of OAuth: pushed authorization requests, tokens bound to a key,
// client assertions, and what an application makes of the profiles of employees.

const start = (browser: Browser, provider: string, label = provider) =>
	browser.request("/sign-in/social", { json: { provider, callbackURL: "/dashboard", errorCallbackURL: "/failed", scopes: ["extra"], additionalParams: { ui_locales: "es", request: "x" } }, label });

/** Signs in, then uses the stored tokens. */
async function use(t: Context, idp: IdentityProvider, provider: string) {
	const browser = t.browser();
	const { url } = t.status(await start(browser, provider), 200).body;
	t.observe(`URL of ${provider}`, url);
	await browser.open(idp.approve(url), { label: `callback of ${provider}` });
	t.check(t.data(await browser.client.getSession()), `signed in with ${provider}`);
	const [account] = t.data(await browser.client.listAccounts());
	await browser.request("/account-info", { query: { accountId: account.id } });
	await browser.request("/refresh-token", { json: { accountId: account.id } });
}

for (const provider of ["required", "off", "configured", "assertion", "endpoint-assertion"]) {
	scenario("generic-oauth-par", `sign in with ${provider}`, (t) => use(t, t.world.pushIdp, provider));
}

scenario("generic-oauth-par", "failures", async (t) => {
	const idp = t.world.pushIdp;
	await start(t.browser(), "no-endpoint");
	for (const [label, answer] of Object.entries({
		refused: { status: 400, json: { error: "invalid_request", error_description: "redirect_uri is not registered" } },
		"no request_uri": { status: 201, json: { expires_in: 60 } },
		"empty request_uri": { status: 201, json: { request_uri: "" } },
		redirected: { status: 307, headers: { location: "https://idp.example.com/par" }, json: {} },
		failed: { status: 500, text: "down" },
	})) {
		idp.pushAnswer = answer;
		await start(t.browser(), "required", label);
	}
	idp.pushAnswer = undefined;
	const browser = t.browser();
	await t.signUp(browser);
	const link = t.status(await browser.request("/link-social", { json: { provider: "required", callbackURL: "/settings" } }), 200).body;
	await browser.open(idp.deny(link.url), { label: "denied" });
	const second = t.status(await browser.request("/link-social", { json: { provider: "required", callbackURL: "/settings", errorCallbackURL: "/failed" } }), 200).body;
	idp.claims = { ...idp.claims, email: "ada@example.com" };
	await browser.open(idp.approve(second.url), { label: "linked" });
	t.data(await browser.client.listAccounts());
});

for (const provider of ["bound", "pushed"]) {
	scenario("generic-oauth-dpop", `sign in with ${provider}`, (t) => use(t, t.world.boundIdp, provider));
	scenario("generic-oauth-dpop", `bearer tokens for ${provider}`, async (t) => {
		t.world.boundIdp.tokenType = "Bearer";
		await use(t, t.world.boundIdp, provider);
	});
}

const document = (issuer?: string) => {
	const idp = "https://idp.example.com";
	return { ...(issuer ? { issuer } : {}), authorization_endpoint: `${idp}/authorize`, token_endpoint: `${idp}/token`, userinfo_endpoint: `${idp}/userinfo`, jwks_uri: `${idp}/jwks` };
};

scenario("generic-oauth-options", "a document of another issuer", async (t) => {
	const late = "https://late-idp.example.com";
	for (const issuer of ["https://idp.example.com", `${late}/tenant`, `${late}//`, "https://user@late-idp.example.com", undefined, `${late}/`]) {
		t.world.on("late-idp.example.com", () => ({ cacheable: true, json: document(issuer) }));
		await t.browser().request("/sign-in/social", { json: { provider: "late", callbackURL: "/x" }, label: `issuer ${issuer}` });
	}
});

const audience = "http://localhost:3000/saml";
const acs = "http://localhost:3000/api/auth/sso/saml2/sp/acs/saml";
const formats = {
	email: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
	unspecified: "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
	persistent: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
};
const samlProvider = (t: Context, mapping?: Record<string, unknown>) => ({
	providerId: "saml",
	issuer: audience,
	domain: "example.com",
	samlConfig: { entryPoint: t.world.saml.ssoURL, callbackUrl: "/dashboard", idpMetadata: { metadata: t.world.saml.metadata }, spMetadata: { entityID: audience }, ...(mapping ? { mapping } : {}) },
});
const oidcProvider = (config: Record<string, unknown> = {}) => ({ providerId: "corp", issuer: "https://idp.example.com", domain: "example.com", oidcConfig: { clientId: "client", clientSecret: "secret", ...config } });

async function register(t: Context, body: Record<string, unknown>) {
	const admin = t.browser();
	await t.signUp(admin, "root@example.com");
	t.status(await admin.request("/sso/register", { json: body }), 200);
	return admin;
}

type Answer = Omit<Parameters<SAMLIdentityProvider["respond"]>[0], "acs" | "audience">;

async function samlSignIn(t: Context, label: string, answer: Answer) {
	const browser = t.browser();
	const { url } = t.status(await browser.request("/sign-in/sso", { json: { providerId: "saml", callbackURL: "/dashboard", errorCallbackURL: "/failed" }, label: `start: ${label}` }), 200).body;
	const request = SAMLIdentityProvider.request(url);
	const SAMLResponse = t.world.saml.respond({ acs, audience, inResponseTo: request.id, ...answer });
	await browser.request(acs, { form: { SAMLResponse, RelayState: request.relayState! }, headers: { origin: "https://saml.example.com", "sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document", cookie: null }, label });
	t.data(await browser.client.getSession());
}

const claim = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress";
const oid = "urn:oid:0.9.2342.19200300.100.1.3";

scenario("sso-saml", "where the address is", async (t) => {
	await register(t, samlProvider(t));
	const opaque = { nameID: "id-1", nameIDFormat: formats.persistent };
	await samlSignIn(t, "attribute", { ...opaque, attributes: { mail: "b@example.com", email: "A@example.com" } });
	await samlSignIn(t, "NameID before other attributes", { nameID: "n@example.com", attributes: { mail: "b@example.com" } });
	await samlSignIn(t, "claim", { nameID: "id-2", nameIDFormat: formats.persistent, attributes: { mail: "b@example.com", [claim]: "c@example.com" } });
	await samlSignIn(t, "mail", { nameID: "id-3", nameIDFormat: formats.unspecified, attributes: { [oid]: "e@example.com", mail: "d@example.com" } });
	await samlSignIn(t, "OID", { nameID: "id-4", nameIDFormat: formats.persistent, attributes: { [oid]: "f@example.com", displayName: "Fay" } });
	for (const format of [formats.unspecified, formats.persistent, "urn:oasis:names:tc:SAML:2.0:nameid-format:emailAddress", null]) {
		await samlSignIn(t, `NameID with the format ${format}`, { nameID: "g@example.com", nameIDFormat: format, attributes: { other: "x" } });
	}
	await samlSignIn(t, "no NameID", { nameID: "", attributes: { email: "h@example.com" } });
});

scenario("sso-saml", "a mapped address", async (t) => {
	await register(t, samlProvider(t, { email: "workEmail", name: "nick" }));
	await samlSignIn(t, "mapped", { nameID: "id-1", nameIDFormat: formats.persistent, attributes: { workEmail: "w@example.com", nick: "Wim" } });
	await samlSignIn(t, "missing", { nameID: "id-2", nameIDFormat: formats.persistent, attributes: { email: "a@example.com", mail: "b@example.com", nick: "Ann" } });
	await samlSignIn(t, "missing, but the NameID is one", { nameID: "n@example.com", attributes: { email: "a@example.com" } });
});

const subjects = ["employee", "refused", "broken", "invalid", "renamed"];

scenario("sso-mapping", "openid connect", async (t) => {
	const admin = await register(t, oidcProvider());
	const signIn = async (label: string, claims: Record<string, unknown>) => {
		const browser = t.browser();
		const { url } = t.status(await browser.request("/sign-in/sso", { json: { providerId: "corp", callbackURL: "/dashboard", errorCallbackURL: "/failed" }, label: `start: ${label}` }), 200).body;
		t.world.idp.claims = claims;
		await browser.open(t.world.idp.approve(url), { label });
		t.data(await browser.client.getSession());
	};
	for (const sub of subjects) await signIn(sub, { sub, email: `${sub}@Example.com`, email_verified: true, name: "Ada", picture: "https://idp.example.com/a.png" });
	await signIn("no address", { sub: "nobody", name: "Nobody" });
	await signIn("no address and no name", { sub: "nameless" });
	await signIn("again", { sub: "nobody", name: "Nobody" });
	await signIn("no address, but refused", { sub: "refused" });
	await admin.request("/sso/providers");
});

scenario("sso-mapping", "saml", async (t) => {
	await register(t, samlProvider(t, { emailVerified: "verified", extraFields: { image: "photo", team: "groups" } }));
	for (const sub of subjects) {
		await samlSignIn(t, sub, { nameID: sub, nameIDFormat: formats.persistent, attributes: { email: `${sub}@Example.com`, verified: "true", givenName: "Ada", surname: "Lovelace", photo: "https://idp.example.com/a.png", groups: "math" } });
	}
	await samlSignIn(t, "no address", { nameID: "nobody", nameIDFormat: formats.persistent, attributes: { displayName: "Nobody" } });
	await samlSignIn(t, "no address and no name", { nameID: "nameless", nameIDFormat: formats.unspecified, attributes: { x: "y" } });
	await samlSignIn(t, "no address, but refused", { nameID: "refused", nameIDFormat: formats.persistent, attributes: { x: "y" } });
});

scenario("sso-mapping", "client assertions", async (t) => {
	const key = { clientSecret: undefined, tokenEndpointAuthentication: "private_key_jwt" };
	const admin = await register(t, oidcProvider(key));
	const signIn = async (label: string) => {
		const browser = t.browser();
		const { url } = t.status(await browser.request("/sign-in/sso", { json: { providerId: "corp", callbackURL: "/dashboard", errorCallbackURL: "/failed" }, label: `start: ${label}` }), 200).body;
		await browser.open(t.world.idp.approve(url), { label });
		t.data(await browser.client.getSession());
	};
	await signIn("default audience");
	for (const clientAssertionAudience of ["issuer", "token_endpoint", "https://idp.example.com", null]) {
		const reply = await admin.request("/sso/update-provider", { json: { providerId: "corp", oidcConfig: { clientAssertionAudience } }, label: `audience ${clientAssertionAudience}` });
		if (reply.status === 200) await signIn(`audience ${clientAssertionAudience}`);
	}
	await admin.request("/sso/register", { json: { ...oidcProvider({ ...key, clientAssertionAudience: "issuer" }), providerId: "second" }, label: "register with an audience" });
	await admin.request("/sso/register", { json: { ...oidcProvider({ ...key, clientAssertionAudience: "both" }), providerId: "third" }, label: "register with an unknown audience" });
	await admin.request("/sso/get-provider", { query: { providerId: "second" } });
});

interop("sso-mapping", "an audience set by one server", async (t) => {
	const admin = t.first.browser();
	await t.signUp(admin, "root@example.com");
	t.status(await admin.request("/sso/register", { json: oidcProvider({ clientSecret: undefined, tokenEndpointAuthentication: "private_key_jwt", clientAssertionAudience: "issuer" }) }), 200);
	const provider = t.status(await t.second.take(admin).request("/sso/get-provider", { query: { providerId: "corp" } }), 200).body;
	t.check(provider.oidcConfig.clientAssertionAudience === "issuer", "the other server returns it");
	const { url } = t.status(await t.first.browser().request("/sign-in/sso", { json: { providerId: "corp", callbackURL: "/dashboard" } }), 200).body;
	const browser = t.second.browser();
	const other = t.status(await browser.request("/sign-in/sso", { json: { providerId: "corp", callbackURL: "/dashboard" } }), 200).body;
	t.check(new URL(url).origin === new URL(other.url).origin, "the same provider");
	t.check((await browser.open(t.world.idp.approve(other.url))).location === "/dashboard", "signed in");
	const { client_assertion } = t.world.requests.findLast((r) => r.label.endsWith("/token"))!.request!.body as Record<string, string>;
	const claims = JSON.parse(Buffer.from(client_assertion!.split(".")[1]!, "base64url").toString());
	t.check(claims.aud === "https://idp.example.com", `for the issuer, got ${claims.aud}`);
});
