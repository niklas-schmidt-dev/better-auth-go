import { constants, createCipheriv, createVerify, publicEncrypt, randomBytes } from "node:crypto";
import { deflateRawSync } from "node:zlib";
import type { Browser } from "../src/browser.ts";
import { type Context, interop, scenario } from "../src/scenario.ts";
import { SAMLIdentityProvider } from "../src/world/saml.ts";

// What enterprise-directory.ts leaves out: failures of providers, changes to
// providers in use, signed requests, encrypted assertions and custom metadata.

const audience = "http://localhost:3000/saml";
const acs = "http://localhost:3000/api/auth/sso/saml2/sp/acs/saml";
const slo = "http://localhost:3000/api/auth/sso/saml2/sp/slo/saml";
const crossSite = { origin: "https://saml.example.com", "sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document", cookie: null };

const oidc = (change: Record<string, unknown> = {}, config: Record<string, unknown> = {}) => ({ providerId: "corp", issuer: "https://idp.example.com", domain: "example.com", oidcConfig: { clientId: "corp-client", clientSecret: "corp-secret", ...config }, ...change });
const saml = (t: Context, config: Record<string, unknown> = {}, change: Record<string, unknown> = {}) => ({
	providerId: "saml",
	issuer: audience,
	domain: "example.com",
	samlConfig: { entryPoint: t.world.saml.ssoURL, callbackUrl: "/dashboard", idpMetadata: { metadata: t.world.saml.metadata }, spMetadata: { entityID: audience }, mapping: { email: "email", firstName: "firstName", lastName: "lastName" }, ...config },
	...change,
});

async function begin(t: Context, body: Record<string, unknown>, label: string) {
	const browser = t.browser();
	const { url } = t.status(await browser.request("/sign-in/sso", { json: { callbackURL: "/dashboard", errorCallbackURL: "/failed", ...body }, label }), 200).body;
	return { browser, url: url as string };
}

async function register(t: Context, body: Record<string, unknown>) {
	const admin = t.browser();
	await t.signUp(admin, "root@example.com");
	t.status(await admin.request("/sso/register", { json: body }), 200);
	return admin;
}

scenario("sso", "answers a provider should not give", async (t) => {
	await register(t, oidc());
	const { idp } = t.world;
	const attempt = async (label: string, prepare: () => void, change: (url: URL) => void = () => {}) => {
		const { browser, url } = await begin(t, { providerId: "corp" }, `${label}: start`);
		prepare();
		const back = new URL(idp.approve(url));
		change(back);
		await browser.open(back.toString(), { label });
		idp.fail.clear();
		idp.idTokenClaims = {};
		idp.claims = { ...idp.claims, sub: "idp-user-1" };
	};
	await attempt("token error with a description", () => idp.fail.set("token", { status: 401, body: { error: "invalid_client", error_description: "client rejected by issuer" } }));
	await attempt("token error without words", () => idp.fail.set("token", { status: 500, body: {} }));
	await attempt("userinfo error", () => idp.fail.set("userinfo", { status: 403, body: { error: "insufficient_scope" } }));
	await attempt("no code", () => {}, (url) => url.searchParams.delete("code"));
	await attempt("error next to a code", () => {}, (url) => url.searchParams.set("error", "server_error"));
	await attempt("another provider in the path", () => {}, (url) => (url.pathname = url.pathname.replace("/corp", "/other")));
	for (const [label, claims] of Object.entries({
		"another issuer": { iss: "https://evil.example.net" },
		"another subject than at userinfo": { sub: "somebody-else" },
		"no subject": { sub: undefined },
		"empty subject": { sub: "" },
		"expired": { exp: 1000000000 },
		"no expiry": { exp: undefined },
		"no time of issue": { iat: undefined },
		"several audiences without azp": { aud: ["corp-client", "other"] },
		"several audiences and another azp": { aud: ["corp-client", "other"], azp: "other" },
	})) await attempt(`ID token: ${label}`, () => (idp.idTokenClaims = claims));
	await attempt("several audiences and the right azp", () => (idp.idTokenClaims = { aud: ["other", "corp-client"], azp: "corp-client" }));
	await attempt("no address", () => (idp.claims = { sub: "nobody" }));
});

// On its own, since a server may keep the keys.
scenario("sso", "a provider without keys", async (t) => {
	await register(t, oidc());
	t.world.idp.fail.set("jwks", { status: 404, body: {} });
	const { browser, url } = await begin(t, { providerId: "corp" }, "start");
	await browser.open(t.world.idp.approve(url));
	t.world.idp.fail.clear();
});

scenario("sso", "changes to a provider in use", async (t) => {
	const admin = await register(t, oidc());
	const signIn = async (label: string) => {
		const { browser, url } = await begin(t, { providerId: "corp" }, `${label}: start`);
		await browser.open(t.world.idp.approve(url), { label });
		return browser;
	};
	await signIn("first sign-in");
	const update = (label: string, json: Record<string, unknown>) => admin.request("/sso/update-provider", { json: { providerId: "corp", ...json }, label });
	await update("issuer with linked accounts", { issuer: "https://other-idp.example.com" });
	await update("client id with linked accounts", { oidcConfig: { clientId: "other" } });
	await update("same issuer", { issuer: "https://idp.example.com" });
	await update("secret, scopes and mapping", { oidcConfig: { clientSecret: "rotated", scopes: ["openid"], mapping: { email: "email", extraFields: { department: "dept" } } } });
	await update("internal endpoint", { oidcConfig: { tokenEndpoint: "http://169.254.169.254/token" } });
	await update("empty secret", { oidcConfig: { clientSecret: "" } });
	await update("private key without a source", { oidcConfig: { tokenEndpointAuthentication: "private_key_jwt" } });
	await update("SAML part of an OpenID Connect provider", { samlConfig: { audience: "x" } });
	await signIn("after the update");
	const open = await begin(t, { providerId: "corp" }, "start before the domain changes");
	await update("domain", { domain: "changed.example.com" });
	await open.browser.open(t.world.idp.approve(open.url), { label: "callback after the domain has changed" });
	await admin.request("/sso/delete-provider", { json: { providerId: "corp" } });
	const again = await t.browser().request("/sign-in/sso", { json: { providerId: "corp", callbackURL: "/dashboard" }, label: "sign in after the deletion" });
	t.status(again, 404);
	t.status(await admin.request("/sso/register", { json: oidc(), label: "register again" }), 200);
	await signIn("the address is taken by an account that was linked before");
});

scenario("sso", "parameters of the authorization URL", async (t) => {
	await register(t, oidc({}, { pkce: false, scopes: ["openid", "groups"] }));
	const browser = t.browser();
	const start = (label: string, body: Record<string, unknown>) => browser.request("/sign-in/sso", { json: { providerId: "corp", callbackURL: "/dashboard", ...body }, label });
	t.observe("extra", (await start("extra", { additionalParams: { prompt: "login", acr_values: "x y" }, loginHint: "ada" })).body.url);
	for (const name of ["state", "client_id", "redirect_uri", "scope", "code_challenge"]) await start(`reserved: ${name}`, { additionalParams: { [name]: "x" } });
	await start("no callbackURL", { callbackURL: undefined });
});

/** Checks the signature over the query as the provider does. */
function verified(url: string, certificate: string): boolean {
	const query = url.slice(url.indexOf("?") + 1);
	const content = query.slice(0, query.indexOf("&Signature="));
	const signature = new URL(url).searchParams.get("Signature") ?? "";
	return createVerify("RSA-SHA256").update(content).verify(certificate, signature, "base64");
}

scenario("sso-saml", "signed requests", async (t) => {
	const { certificate, key } = t.world.saml.serviceProvider;
	const metadata = t.world.saml.metadata.replace('WantAuthnRequestsSigned="false"', 'WantAuthnRequestsSigned="true"');
	await register(t, saml(t, { authnRequestsSigned: true, privateKey: key, idpMetadata: { metadata } }));
	await t.browser().request("/sso/saml2/sp/metadata", { query: { providerId: "saml" } });
	const { browser, url } = await begin(t, { providerId: "saml" }, "start");
	t.observe("algorithm", new URL(url).searchParams.get("SigAlg"));
	t.check(verified(url, certificate), "the signature is right");
	const request = SAMLIdentityProvider.request(url);
	const done = await browser.request(acs, { form: { SAMLResponse: t.world.saml.respond({ acs, audience, inResponseTo: request.id }), RelayState: request.relayState! }, headers: crossSite, label: "response" });
	t.check(done.location?.includes("/dashboard"), `signed in, got ${done.location}`);
});

scenario("sso-saml", "a request for a signature without a key", async (t) => {
	await register(t, saml(t, { authnRequestsSigned: true }));
	t.status(await t.browser().request("/sign-in/sso", { json: { providerId: "saml", callbackURL: "/dashboard" } }), 400);
	t.status(await t.browser().request("/sign-in/sso", { json: { providerId: "saml", callbackURL: "/dashboard", additionalParams: { x: "y" } }, label: "additional parameters" }), 400);
});

/** Encrypts the assertion like a provider: AES with a random key, which RSA-OAEP wraps. */
function encrypt(response: string, certificate: string, algorithm: "aes256-gcm" | "aes128-cbc"): string {
	const xml = Buffer.from(response, "base64").toString();
	const plain = xml.match(/<saml:Assertion [\s\S]*<\/saml:Assertion>/)![0];
	const content = plain.replace("<saml:Assertion ", '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ');
	const gcm = algorithm === "aes256-gcm";
	const key = randomBytes(gcm ? 32 : 16);
	const iv = randomBytes(gcm ? 12 : 16);
	const cipher = gcm ? createCipheriv("aes-256-gcm", key, iv) : createCipheriv("aes-128-cbc", key, iv);
	const data = Buffer.concat([iv, cipher.update(content, "utf8"), cipher.final(), ...(gcm ? [(cipher as ReturnType<typeof createCipheriv> & { getAuthTag(): Buffer }).getAuthTag()] : [])]);
	const wrapped = publicEncrypt({ key: certificate, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha1" }, key);
	const method = gcm ? "http://www.w3.org/2009/xmlenc11#aes256-gcm" : "http://www.w3.org/2001/04/xmlenc#aes128-cbc";
	return Buffer.from(
		xml.replace(
			plain,
			`<saml:EncryptedAssertion><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Type="http://www.w3.org/2001/04/xmlenc#Element"><xenc:EncryptionMethod Algorithm="${method}"/><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/><xenc:CipherData><xenc:CipherValue>${wrapped.toString("base64")}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>${data.toString("base64")}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion>`,
		),
	).toString("base64");
}

const respondTo = (t: Context, browser: Browser, url: string, label: string, change: Partial<Parameters<SAMLIdentityProvider["respond"]>[0]> = {}, wrap = (response: string) => response) => {
	const request = SAMLIdentityProvider.request(url);
	return browser.request(acs, { form: { SAMLResponse: wrap(t.world.saml.respond({ acs, audience, inResponseTo: request.id, ...change })), RelayState: request.relayState! }, headers: crossSite, label });
};

const serviceProviderMetadata = (certificate: string, attributes = "", location = acs) =>
	`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="${audience}"><md:SPSSODescriptor${attributes} protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${certificate.replace(/-----[^-]+-----|\s/g, "")}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat><md:AssertionConsumerService index="0" Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${location}"/></md:SPSSODescriptor></md:EntityDescriptor>`;

scenario("sso-saml", "encrypted assertions", async (t) => {
	const { certificate, key } = t.world.saml.serviceProvider;
	await register(t, saml(t, { idpMetadata: { metadata: t.world.saml.metadata, isAssertionEncrypted: true }, spMetadata: { metadata: serviceProviderMetadata(certificate), encPrivateKey: key, isAssertionEncrypted: true } }));
	const attempt = async (label: string, change: Parameters<typeof respondTo>[4], wrap: (response: string) => string) => {
		const { browser, url } = await begin(t, { providerId: "saml" }, `${label}: start`);
		return respondTo(t, browser, url, label, change, wrap);
	};
	for (const algorithm of ["aes256-gcm", "aes128-cbc"] as const) {
		const done = await attempt(algorithm, {}, (response) => encrypt(response, certificate, algorithm));
		t.check(done.location === "/dashboard", `signed in, got ${done.location}`);
	}
	await attempt("not signed", { sign: [] }, (response) => encrypt(response, certificate, "aes256-gcm"));
	await attempt("not encrypted", {}, (response) => response);
	await attempt("for somebody else", {}, (response) => encrypt(response, t.world.saml.certificate, "aes256-gcm"));
	await attempt("another audience", { audience: "https://other.example.com" }, (response) => encrypt(response, certificate, "aes256-gcm"));
});

scenario("sso-saml", "metadata of the application", async (t) => {
	const { certificate } = t.world.saml.serviceProvider;
	const admin = await register(t, saml(t, { spMetadata: { metadata: serviceProviderMetadata(certificate, ' WantAssertionsSigned="1"') } }));
	await t.browser().request("/sso/saml2/sp/metadata", { query: { providerId: "saml" } });
	for (const [label, sign] of Object.entries({ "signed response": ["response"], "signed assertion": ["assertion"] } as const)) {
		const { browser, url } = await begin(t, { providerId: "saml" }, `${label}: start`);
		await respondTo(t, browser, url, label, { sign: [...sign] });
	}
	for (const [label, metadata] of Object.entries({
		"no metadata at all": "<x/>",
		"boolean in capitals": serviceProviderMetadata(certificate, ' WantAssertionsSigned="TRUE"'),
		"asks for less": serviceProviderMetadata(certificate),
		"relative location": serviceProviderMetadata(certificate, "", "/acs"),
		"location with a fragment": serviceProviderMetadata(certificate, "", `${acs}#x`),
		"no namespace": serviceProviderMetadata(certificate).replaceAll("md:", ""),
	})) await admin.request("/sso/register", { json: saml(t, { wantAssertionsSigned: true, spMetadata: { metadata } }, { providerId: `x-${label.replaceAll(" ", "-")}` }), label });
});

scenario("sso-saml", "changes to a provider in use", async (t) => {
	const admin = await register(t, saml(t, { cert: t.world.saml.certificate, idpMetadata: { entityID: t.world.saml.entityID } }));
	const first = await begin(t, { providerId: "saml" }, "start");
	await respondTo(t, first.browser, first.url, "sign in");
	const update = (label: string, samlConfig: Record<string, unknown>) => admin.request("/sso/update-provider", { json: { providerId: "saml", samlConfig }, label });
	await update("audience with linked accounts", { audience: "other" });
	await update("entry point with linked accounts", { entryPoint: "https://saml.example.com/other" });
	await update("a second certificate", { cert: [t.world.saml.certificate, t.world.saml.serviceProvider.certificate] });
	await update("callback", { idpInitiatedCallbackUrl: "/portal" });
	await update("callback, another site in disguise", { idpInitiatedCallbackUrl: "/\\evil.example.net" });
	const open = await begin(t, { providerId: "saml" }, "start before a change");
	await update("no callback", { idpInitiatedCallbackUrl: null });
	await respondTo(t, open.browser, open.url, "response after the change");
	await admin.request("/sso/get-provider", { query: { providerId: "saml" } });
});

scenario("sso-saml", "logout with the redirect binding", async (t) => {
	await register(t, saml(t));
	const { browser, url } = await begin(t, { providerId: "saml" }, "start");
	await respondTo(t, browser, url, "sign in");
	const message = t.world.saml.logoutRequest(slo);
	const query = new URLSearchParams({ SAMLRequest: deflateRawSync(Buffer.from(message, "base64")).toString("base64"), RelayState: "state-of-the-provider" });
	const answer = await t.browser().open(`${slo}?${query}`, { label: "logout request" });
	t.check(answer.location?.startsWith(`${t.world.saml.sloURL}?SAMLResponse=`), `answers the provider, got ${answer.location}`);
	t.check((await browser.request("/get-session")).body === null, "the session has ended");
});

scenario("sso-saml-closed", "requested sign-up", async (t) => {
	await register(t, saml(t));
	for (const requestSignUp of [false, true]) {
		const label = `requestSignUp ${requestSignUp}`;
		const { browser, url } = await begin(t, { providerId: "saml", requestSignUp }, `${label}: start`);
		const done = await respondTo(t, browser, url, label);
		t.check(done.location?.includes("error=signup_disabled"), `no new user, got ${done.location}`);
	}
	await t.signUp(t.browser(), "idp.user@example.com");
	const { browser, url } = await begin(t, { providerId: "saml", requestSignUp: true }, "existing address: start");
	await respondTo(t, browser, url, "existing address");
});

for (const config of ["sso-saml-trusted", "sso-saml-domain"]) {
	for (const mapped of [true, false]) {
		scenario(config, `users who exist already, emailVerified ${mapped ? "mapped" : "not mapped"}`, async (t) => {
			const mapping = { email: "email", firstName: "firstName", lastName: "lastName", ...(mapped ? { emailVerified: "verified" } : {}) };
			const admin = await register(t, saml(t, { mapping }, { domain: "example.com,partner.example.org" }));
			if (config === "sso-saml-domain") {
				const { domainVerificationToken } = t.status(await admin.request("/sso/request-domain-verification", { json: { providerId: "saml" } }), 201).body;
				for (const domain of ["example.com", "partner.example.org"]) t.world.dns.set(`_conformance-saml.${domain}`, [`_conformance-saml=${domainVerificationToken}`]);
				t.status(await admin.request("/sso/verify-domain", { json: { providerId: "saml" } }), 204);
			}
			for (const email of ["a@example.com", "b@example.com", "c@sub.example.com", "d@other.example.net", "e@partner.example.org", "f@notexample.com", "g@example.com.example.net", "h@example.com"]) {
				await t.signUp(t.browser(), email);
				if (email !== "b@example.com") await t.db.update("user", { emailVerified: true }, { email });
			}
			for (const [email, verified] of [
				["a@example.com", "true"],
				["b@example.com", "true"],
				["c@sub.example.com", "true"],
				["d@other.example.net", "false"],
				["d@other.example.net", "true"],
				["e@partner.example.org", "false"],
				["f@notexample.com", ""],
				["g@example.com.example.net", "no"],
				["H@EXAMPLE.com", "1"],
				["new@example.com", "true"],
				["new@other.example.net", "TRUE"],
			] as const) {
				const label = `${email}, verified ${verified || "empty"}`;
				const { browser, url } = await begin(t, { providerId: "saml" }, `${label}: start`);
				await respondTo(t, browser, url, label, { nameID: `name-${email}`, attributes: { email, firstName: "F", lastName: "L", verified } });
				await browser.request("/get-session", { label: `${label}: session` });
			}
		});
	}
}

interop("sso", "a flow across two servers", async (t) => {
	const admin = t.first.browser();
	await t.signUp(admin, "root@example.com");
	t.status(await admin.request("/sso/register", { json: oidc() }), 200);
	const a = t.first.browser();
	const { url } = t.status(await a.request("/sign-in/sso", { json: { email: "idp.user@example.com", callbackURL: "/dashboard" } }), 200).body;
	const b = t.second.take(a);
	const done = await b.open(t.world.idp.approve(url));
	t.check(done.location === "/dashboard", `signed in, got ${done.location}`);
	t.status(await t.second.take(admin).request("/sso/update-provider", { json: { providerId: "corp", oidcConfig: { scopes: ["openid", "email"] } } }), 200);
	const c = t.first.browser();
	const next = t.status(await c.request("/sign-in/sso", { json: { providerId: "corp", callbackURL: "/dashboard" } }), 200).body;
	t.check(new URL(next.url).searchParams.get("scope") === "openid email", "the change of the other server");
	t.check((await t.second.take(c).open(t.world.idp.approve(next.url))).location === "/dashboard", "signed in again");
	t.status(await t.second.take(admin).request("/sso/delete-provider", { json: { providerId: "corp" } }), 200);
});

interop("sso-domain", "tokens for a domain", async (t) => {
	const admin = t.first.browser();
	await t.signUp(admin, "root@example.com");
	const { domainVerificationToken } = t.status(await admin.request("/sso/register", { json: oidc() }), 200).body;
	t.world.dns.set("_conformance-corp.example.com", [domainVerificationToken]);
	const other = t.second.take(admin);
	t.check(t.status(await other.request("/sso/request-domain-verification", { json: { providerId: "corp" } }), 201).body.domainVerificationToken === domainVerificationToken, "the same token");
	t.status(await other.request("/sso/verify-domain", { json: { providerId: "corp" } }), 204);
	t.check((await admin.request("/sso/get-provider", { query: { providerId: "corp" } })).body.domainVerified === true, "verified for both");
	t.world.dns.clear();
});

interop("sso-saml", "assertions and logout", async (t) => {
	const admin = t.first.browser();
	await t.signUp(admin, "root@example.com");
	t.status(await admin.request("/sso/register", { json: saml(t as unknown as Context) }), 200);
	const SAMLResponse = t.world.saml.respond({ acs, audience });
	const browser = t.first.browser();
	const done = await browser.request(acs, { form: { SAMLResponse }, headers: crossSite });
	t.check(done.location === "/from-idp", `signed in, got ${done.location}`);
	const replayed = await t.second.browser().request(acs, { form: { SAMLResponse }, headers: crossSite, label: "at the other server" });
	t.check(replayed.location?.includes("error=replay_detected"), `an assertion works once, got ${replayed.location}`);
	const logout = await t.second.browser().request(slo, { form: { SAMLRequest: t.world.saml.logoutRequest(slo) }, headers: crossSite, label: "logout request at the other server" });
	t.status(logout, 200);
	t.check((await browser.request("/get-session")).body === null, "the session of the first server has ended");
});
