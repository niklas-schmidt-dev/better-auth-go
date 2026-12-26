import type { Browser } from "../src/browser.ts";
import { type Context, password, scenario } from "../src/scenario.ts";
import { SAMLIdentityProvider } from "../src/world/saml.ts";

for (const config of ["sso", "sso-domain", "sso-saml", "scim", "scim-managed", "stripe", "stripe-organization"]) {
	scenario(config, "schema", async (t) => {
		t.observe("structure", await t.db.structure());
	});
}

const oidc = (change: Record<string, unknown> = {}, config: Record<string, unknown> = {}) => ({ providerId: "corp", issuer: "https://idp.example.com", domain: "example.com", oidcConfig: { clientId: "corp-client", clientSecret: "corp-secret", ...config }, ...change });

scenario("sso", "openid connect", async (t) => {
	const admin = t.browser();
	await t.signUp(admin, "root@example.com");
	const provider = t.status(await admin.request("/sso/register", { json: oidc() }), 200).body;
	t.check(provider.redirectURI?.includes("/sso/callback/corp"), "a callback of its own");
	const signIn = async (body: Record<string, unknown>, browser = t.browser()) => ({ browser, reply: await browser.request("/sign-in/sso", { json: { callbackURL: "/dashboard", errorCallbackURL: "/failed", newUserCallbackURL: "/welcome", ...body } }) });
	const first = await signIn({ email: "idp.user@example.com" });
	t.observe("authorization URL", first.reply.body.url);
	const done = await first.browser.open(t.world.idp.approve(first.reply.body.url));
	t.check(done.location === "/welcome", `signed up, got ${done.location}`);
	t.data(await first.browser.client.getSession());
	t.data(await first.browser.client.listAccounts());
	for (const [label, body] of Object.entries({ "by provider": { providerId: "corp" }, "by domain": { domain: "example.com" }, "with hint and scopes": { providerId: "corp", loginHint: "x@example.com", scopes: ["openid", "groups"] } })) {
		const { browser, reply } = await signIn(body);
		t.observe(label, reply.body.url);
		await browser.open(t.world.idp.approve(reply.body.url));
	}
	await signIn({ email: "x@unknown.example.net" });
	await signIn({ providerId: "unknown" });
	await signIn({});
	await signIn({ providerId: "corp", callbackURL: "https://evil.example.net" });
	{
		const { browser, reply } = await signIn({ providerId: "corp" });
		await browser.open(t.world.idp.deny(reply.body.url, "access_denied", "No"));
	}
	{
		const { browser, reply } = await signIn({ providerId: "corp" });
		t.world.idp.fail.set("token", { status: 400, body: { error: "invalid_grant" } });
		await browser.open(t.world.idp.approve(reply.body.url));
		t.world.idp.fail.clear();
	}
	{
		const { browser, reply } = await signIn({ providerId: "corp" });
		t.world.idp.idTokenClaims = { aud: "other" };
		await browser.open(t.world.idp.approve(reply.body.url), { label: "id token for another client" });
		t.world.idp.idTokenClaims = {};
	}
	await t.browser().open("/sso/callback/corp?code=x&state=y");
	await t.browser().open("/sso/callback/corp?error=access_denied");
	await t.browser().open("/sso/callback/unknown?code=x");
});

scenario("sso", "manage providers", async (t) => {
	const admin = t.browser();
	await t.signUp(admin);
	await t.browser().request("/sso/register", { json: oidc() });
	t.status(await admin.request("/sso/register", { json: oidc() }), 200);
	await admin.request("/sso/register", { json: oidc(), label: "same id" });
	for (const [label, body] of Object.entries({
		"bad issuer": oidc({ providerId: "a", issuer: "not a url" }),
		"unreachable discovery": oidc({ providerId: "b", issuer: "https://down.example.com" }),
		"untrusted issuer": oidc({ providerId: "c", issuer: "https://evil.example.net" }),
		"no configuration": { providerId: "d", issuer: "https://idp.example.com", domain: "d.example.com" },
		"skip discovery": oidc({ providerId: "e", domain: "e.example.com" }, { skipDiscovery: true, authorizationEndpoint: "https://idp.example.com/authorize", tokenEndpoint: "https://idp.example.com/token", jwksEndpoint: "https://idp.example.com/jwks", userInfoEndpoint: "https://idp.example.com/userinfo", mapping: { email: "email", name: "preferred_username" }, scopes: ["openid"], pkce: false, tokenEndpointAuthentication: "client_secret_post" }),
	})) await admin.request("/sso/register", { json: body, label: `register: ${label}` });
	await admin.request("/sso/providers");
	await admin.request("/sso/get-provider", { query: { providerId: "corp" } });
	await admin.request("/sso/get-provider", { query: { providerId: "unknown" } });
	await admin.request("/sso/update-provider", { json: { providerId: "corp", domain: "corp.example.com", oidcConfig: { clientId: "new-client" } } });
	await admin.request("/sso/update-provider", { json: { providerId: "corp" } });
	const eve = t.browser();
	await t.signUp(eve, "eve@example.com");
	for (const [path, json] of [["/sso/update-provider", { providerId: "corp", domain: "evil.example.net" }], ["/sso/delete-provider", { providerId: "corp" }]] as const) await eve.request(path, { json, label: `as another user: ${path}` });
	await eve.request("/sso/get-provider", { query: { providerId: "corp" }, label: "as another user: get" });
	await eve.request("/sso/providers", { label: "as another user: list" });
	await admin.request("/sso/register", { json: oidc({ providerId: "third", domain: "third.example.com" }), label: "third" });
	await admin.request("/sso/register", { json: oidc({ providerId: "fourth", domain: "fourth.example.com" }), label: "over the limit" });
	await admin.request("/sso/delete-provider", { json: { providerId: "corp" } });
	await admin.request("/sso/delete-provider", { json: { providerId: "corp" }, label: "delete twice" });
});

scenario("sso", "organization provisioning", async (t) => {
	const admin = t.browser();
	await t.signUp(admin, "root@example.com");
	const organization = t.data(await admin.client.organization.create({ name: "Acme", slug: "acme" }));
	t.status(await admin.request("/sso/register", { json: oidc({ organizationId: organization.id }) }), 200);
	const browser = t.browser();
	const { url } = t.status(await browser.request("/sign-in/sso", { json: { organizationSlug: "acme", callbackURL: "/dashboard" } }), 200).body;
	await browser.open(t.world.idp.approve(url));
	t.check(t.data(await browser.client.organization.list()).length === 1, "a member now");
	const eve = t.browser();
	await t.signUp(eve, "eve@example.com");
	await eve.request("/sso/register", { json: oidc({ providerId: "evil", organizationId: organization.id }), label: "for a foreign organization" });
	await admin.request("/sso/get-provider", { query: { providerId: "corp" } });
});

scenario("sso-domain", "verified domains and a shared callback", async (t) => {
	const admin = t.browser();
	await t.signUp(admin, "root@example.com");
	const provider = t.status(await admin.request("/sso/register", { json: oidc() }), 200).body;
	t.check(provider.domainVerificationToken, "a token to publish");
	const unverified = t.browser();
	await unverified.request("/sign-in/sso", { json: { providerId: "corp", callbackURL: "/dashboard" }, label: "before verification" });
	await admin.request("/sso/verify-domain", { json: { providerId: "corp" }, label: "nothing published" });
	const again = t.status(await admin.request("/sso/request-domain-verification", { json: { providerId: "corp" } }), 201).body;
	t.world.dns.set("_conformance-corp.example.com", [`_conformance-corp=wrong`]);
	await admin.request("/sso/verify-domain", { json: { providerId: "corp" }, label: "wrong record" });
	t.world.dns.set("_conformance-corp.example.com", ["v=spf1 -all", `_conformance-corp=${again.domainVerificationToken}`]);
	await admin.request("/sso/verify-domain", { json: { providerId: "corp" }, label: "published" });
	await admin.request("/sso/verify-domain", { json: { providerId: "corp" }, label: "verify twice" });
	await admin.request("/sso/verify-domain", { json: { providerId: "unknown" } });
	const browser = t.browser();
	const closed = t.status(await browser.request("/sign-in/sso", { json: { providerId: "corp", callbackURL: "/dashboard", errorCallbackURL: "/failed" } }), 200).body;
	t.observe("redirect_uri", new URL(closed.url).searchParams.get("redirect_uri"));
	await browser.open(t.world.idp.approve(closed.url), { label: "implicit sign-up is off" });
	const open = t.status(await browser.request("/sign-in/sso", { json: { providerId: "corp", callbackURL: "/dashboard", requestSignUp: true } }), 200).body;
	await browser.open(t.world.idp.approve(open.url), { label: "explicit sign-up" });
	t.data(await browser.client.getSession());
});

const saml = (t: Context, change: Record<string, unknown> = {}) => ({
	providerId: "saml",
	issuer: "http://localhost:3000/saml",
	domain: "example.com",
	samlConfig: {
		entryPoint: t.world.saml.ssoURL,
		cert: t.world.saml.certificate,
		callbackUrl: "http://localhost:3000/dashboard",
		audience: "http://localhost:3000/saml",
		wantAssertionsSigned: true,
		idpMetadata: { metadata: t.world.saml.metadata },
		spMetadata: { entityID: "http://localhost:3000/saml" },
		identifierFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
		mapping: { email: "email", firstName: "firstName", lastName: "lastName" },
		...change,
	},
});
const acs = "http://localhost:3000/api/auth/sso/saml2/sp/acs/saml";

async function samlLogin(t: Context, browser: Browser) {
	const reply = t.status(await browser.request("/sign-in/sso", { json: { providerId: "saml", callbackURL: "/dashboard", errorCallbackURL: "/failed" } }), 200);
	const request = SAMLIdentityProvider.request(reply.body.url);
	return { url: reply.body.url as string, ...request };
}
const post = (browser: Browser, SAMLResponse: string, RelayState: string | null, label: string) =>
	browser.request(acs, { form: { SAMLResponse, ...(RelayState ? { RelayState } : {}) }, headers: { origin: "https://saml.example.com", "sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document", cookie: null }, label });

scenario("sso-saml", "sign in", async (t) => {
	const admin = t.browser();
	await t.signUp(admin, "root@example.com");
	const provider = await admin.request("/sso/register", { json: saml(t) });
	t.status(provider, 200);
	await t.browser().request("/sso/saml2/sp/metadata", { query: { providerId: "saml" } });
	const browser = t.browser();
	const login = await samlLogin(t, browser);
	t.observe("AuthnRequest", { ...login.attributes, ID: login.attributes.ID?.length, destination: login.url.split("?")[0] });
	const audience = "http://localhost:3000/saml";
	const response = t.world.saml.respond({ acs, audience, inResponseTo: login.id });
	const done = await post(browser, response, login.relayState, "valid response");
	t.check(done.location?.includes("/dashboard"), `signed in, got ${done.status} ${done.location} ${done.text}`);
	t.data(await browser.client.getSession());
	t.data(await browser.client.listAccounts());
	await post(browser, response, login.relayState, "replayed response");
	const attempt = async (label: string, change: Partial<Parameters<SAMLIdentityProvider["respond"]>[0]>) => {
		const other = t.browser();
		const next = await samlLogin(t, other);
		await post(other, t.world.saml.respond({ acs, audience, inResponseTo: next.id, ...change }), next.relayState, label);
	};
	await attempt("response signed too", { sign: ["assertion", "response"] });
	await attempt("only the response signed", { sign: ["response"] });
	await attempt("not signed", { sign: [] });
	await attempt("other audience", { audience: "https://other.example.com" });
	await attempt("other issuer", { issuer: "https://evil.example.net" });
	await attempt("other recipient", { recipient: "https://evil.example.net/acs" });
	await attempt("other destination", { destination: "https://evil.example.net/acs" });
	await attempt("expired", { notBefore: -7200, notOnOrAfter: -3600 });
	await attempt("expired within the skew", { notBefore: -600, notOnOrAfter: -60 });
	await attempt("not yet valid", { notBefore: 3600, notOnOrAfter: 7200 });
	await attempt("unknown request", { inResponseTo: "_unknown" });
	await attempt("failed status", { status: "Requester" });
	await attempt("changed after signing", { tamper: (xml) => xml.replaceAll("idp.user@example.com", "root@example.com") });
	await attempt("no email", { attributes: { firstName: "No", lastName: "Email" }, nameID: "just-an-id" });
	await post(t.browser(), "bm90IHhtbA==", null, "not xml");
	await post(t.browser(), "%%%", null, "not base64");
	await t.browser().request(acs, { form: {}, label: "no response" });
	await t.browser().open(acs, { label: "GET" });
});

scenario("sso-saml", "started by the identity provider", async (t) => {
	const admin = t.browser();
	await t.signUp(admin, "root@example.com");
	t.status(await admin.request("/sso/register", { json: saml(t) }), 200);
	const browser = t.browser();
	const unsolicited = () => t.world.saml.respond({ acs, audience: "http://localhost:3000/saml" });
	await post(browser, unsolicited(), null, "no relay state");
	t.data(await browser.client.getSession());
	await post(t.browser(), unsolicited(), "/inside", "relative relay state");
	await post(t.browser(), unsolicited(), "https://evil.example.net", "foreign relay state");
	const signedIn = t.browser();
	const login = await samlLogin(t, signedIn);
	await post(signedIn, t.world.saml.respond({ acs, audience: "http://localhost:3000/saml", inResponseTo: login.id }), login.relayState, "sign in");
	const logout = await signedIn.request("/sso/saml2/logout/saml", { json: { callbackURL: "/bye" }, label: "single logout" });
	if (logout.location ?? logout.body?.url) {
		const request = SAMLIdentityProvider.request(logout.location ?? logout.body.url);
		t.observe("LogoutRequest", { ...request.attributes, ID: request.attributes.ID?.length });
	}
	await signedIn.request("/get-session");
	// The provider ends the session of a user who is signed in here.
	const other = t.browser();
	const second = await samlLogin(t, other);
	await post(other, t.world.saml.respond({ acs, audience: "http://localhost:3000/saml", inResponseTo: second.id }), second.relayState, "sign in again");
	const slo = "http://localhost:3000/api/auth/sso/saml2/sp/slo/saml";
	const answer = await other.request(slo, { form: { SAMLRequest: t.world.saml.logoutRequest(slo), RelayState: "/after" }, headers: { origin: "https://saml.example.com", "sec-fetch-site": "cross-site" }, label: "logout request" });
	t.check(answer.status < 400, `the logout request is accepted, got ${answer.status} ${answer.text}`);
	await other.request("/get-session");
	await t.browser().request(slo, { form: { SAMLRequest: "garbage" }, label: "garbage logout request" });
	await t.browser().open(slo, { label: "logout endpoint without a message" });
});

scenario("sso-saml-strict", "registration and unsolicited responses", async (t) => {
	const admin = t.browser();
	await t.signUp(admin, "root@example.com");
	for (const [label, change] of Object.entries({ "no certificate": { cert: undefined, idpMetadata: { entityID: "x" } }, "bad entry point": { entryPoint: "nope" }, "weak algorithm": { signatureAlgorithm: "http://www.w3.org/2000/09/xmldsig#rsa-sha1" }, "broken metadata": { idpMetadata: { metadata: "<broken" } } })) await admin.request("/sso/register", { json: { ...saml(t, change), providerId: label.replaceAll(" ", "-") }, label: `register: ${label}` });
	t.status(await admin.request("/sso/register", { json: saml(t) }), 200);
	await post(t.browser(), t.world.saml.respond({ acs, audience: "http://localhost:3000/saml" }), null, "unsolicited");
	const browser = t.browser();
	const login = await samlLogin(t, browser);
	await post(browser, t.world.saml.respond({ acs, audience: "http://localhost:3000/saml", inResponseTo: login.id, notBefore: -600, notOnOrAfter: -10 }), login.relayState, "expired beyond the skew");
	const next = await samlLogin(t, browser);
	await post(browser, t.world.saml.respond({ acs, audience: "http://localhost:3000/saml", inResponseTo: next.id }), next.relayState, "valid");
	t.data(await browser.client.getSession());
	await t.browser().open("/sso/saml2/sp/slo/saml", { label: "logout endpoint without a message" });
});

const scimToken = "scim-token-0123456789abcdef0123456789abcdef";
const userSchema = "urn:ietf:params:scim:schemas:core:2.0:User";
const groupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group";
const patchSchema = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const machine = { origin: null, "sec-fetch-site": null, "sec-fetch-mode": null, "sec-fetch-dest": null };

const directory = (t: Context, token = scimToken) => {
	const browser = t.browser();
	return (method: string, path: string, json?: unknown, label?: string) => browser.request(`/scim/v2${path}`, { method, json, label: label && `${method} ${label}`, headers: { ...machine, authorization: `Bearer ${token}`, ...(json ? { "content-type": "application/scim+json" } : {}) } });
};
const person = (userName: string, change: Record<string, unknown> = {}) => ({ schemas: [userSchema], userName, name: { givenName: "Ada", familyName: "Lovelace", formatted: "Ada Lovelace" }, emails: [{ value: userName, primary: true, type: "work" }], active: true, externalId: `ext-${userName}`, ...change });

scenario("scim", "discovery and authentication", async (t) => {
	const call = directory(t);
	for (const path of ["/ServiceProviderConfig", "/ResourceTypes", "/ResourceTypes/User", "/ResourceTypes/Nope", "/Schemas", `/Schemas/${userSchema}`, "/Schemas/nope"]) await call("GET", path);
	for (const [label, authorization] of [["none", null], ["wrong", "Bearer wrong"], ["basic", "Basic eDp5"], ["empty", "Bearer "]] as const) await t.browser().request("/scim/v2/Users", { headers: { authorization }, label: `Users with ${label}` });
	const reader = directory(t, `reader-${scimToken}`);
	await reader("GET", "/Users");
	await reader("POST", "/Users", person("ada@example.com"), "Users, read only");
	await call("GET", "/Nope");
	await call("PUT", "/Users");
});

scenario("scim", "users", async (t) => {
	const call = directory(t);
	const created = t.status(await call("POST", "/Users", person("ada@example.com")), 201);
	const id = created.body.id;
	t.check(created.location?.includes(id), "Location names the resource");
	await call("POST", "/Users", person("ADA@example.com"), "Users, same name");
	await call("POST", "/Users", person("bob@example.com", { name: { formatted: "Bob" }, title: "Engineer", "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": { department: "R&D", employeeNumber: "7" }, schemas: [userSchema, "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"] }));
	await call("GET", `/Users/${id}`);
	await call("GET", `/Users/${id}?attributes=userName,emails.value`, undefined, "Users/x, some attributes");
	await call("GET", `/Users/${id}?excludedAttributes=emails`, undefined, "Users/x, without emails");
	await call("GET", "/Users/unknown");
	await call("GET", "/Users");
	for (const [label, query] of Object.entries({ "page 1": "startIndex=1&count=1", "page 2": "startIndex=2&count=1", "count 0": "count=0", "by name": `filter=${encodeURIComponent('userName eq "ada@example.com"')}`, "by external id": `filter=${encodeURIComponent('externalId eq "ext-bob@example.com"')}`, "nobody": `filter=${encodeURIComponent('userName eq "x"')}`, "unsupported filter": `filter=${encodeURIComponent('title co "Eng"')}`, "broken filter": "filter=userName+eq" })) await call("GET", `/Users?${query}`, undefined, `Users, ${label}`);
	await call("PUT", `/Users/${id}`, person("ada@example.com", { name: { givenName: "Augusta", familyName: "King" }, displayName: "Countess", emails: [{ value: "ada@example.com", primary: true }, { value: "home@example.com", type: "home" }] }));
	const patch = (label: string, ...Operations: unknown[]) => call("PATCH", `/Users/${id}`, { schemas: [patchSchema], Operations }, `Users/x, ${label}`);
	await patch("replace a member", { op: "replace", path: "displayName", value: "Lady Lovelace" });
	await patch("Entra spelling", { op: "Replace", path: "active", value: "False" });
	await patch("without path", { op: "replace", value: { active: true, "name.familyName": "Byron" } });
	await patch("filtered path", { op: "replace", path: 'emails[type eq "home"].value', value: "new-home@example.com" });
	await patch("add and remove", { op: "add", path: "title", value: "Analyst" }, { op: "remove", path: "externalId" });
	await patch("unknown operation", { op: "move", path: "title" });
	await patch("read-only member", { op: "replace", path: "id", value: "x" });
	await call("PATCH", `/Users/${id}`, { Operations: [] }, "Users/x, no schema");
	for (const [label, body] of Object.entries({ "no userName": person("x@example.com", { userName: undefined }), "no schema": person("y@example.com", { schemas: [] }), "bad email": person("z@example.com", { emails: [{ value: "nope" }] }), "two primaries": person("w@example.com", { emails: [{ value: "a@example.com", primary: true }, { value: "b@example.com", primary: true }] }) })) await call("POST", "/Users", body, `Users, ${label}`);
	await directory(t, `other-${scimToken}`)("GET", `/Users/${id}`, undefined, "Users/x of another connection");
	await directory(t, `other-${scimToken}`)("GET", "/Users", undefined, "Users of another connection");
	t.status(await call("DELETE", `/Users/${id}`), 204);
	await call("DELETE", `/Users/${id}`, undefined, "Users/x twice");
	await call("GET", `/Users/${id}`);
});

scenario("scim", "deactivation ends sessions", async (t) => {
	const browser = t.browser();
	const { user } = await t.signUp(browser, "ada@example.com");
	const call = directory(t);
	const created = await call("POST", "/Users", person("ada@example.com"), "Users, existing account");
	t.observe("linked", (await t.db.rows("scimUser")).map((r) => r.userId === user.id));
	if (created.status === 201) await call("PATCH", `/Users/${created.body.id}`, { schemas: [patchSchema], Operations: [{ op: "replace", path: "active", value: false }] });
	await browser.request("/get-session");
	await t.browser().request("/sign-in/email", { json: { email: "ada@example.com", password } });
});

scenario("scim", "groups", async (t) => {
	const call = directory(t);
	const ids = [];
	for (const name of ["ada@example.com", "bob@example.com"]) ids.push(t.status(await call("POST", "/Users", person(name)), 201).body.id);
	const created = t.status(await call("POST", "/Groups", { schemas: [groupSchema], displayName: "Engineers", externalId: "g1", members: [{ value: ids[0] }] }), 201).body;
	await call("POST", "/Groups", { schemas: [groupSchema], displayName: "Engineers" }, "Groups, same name");
	await call("POST", "/Groups", { schemas: [groupSchema], displayName: "Ghosts", members: [{ value: "unknown" }] }, "Groups, unknown member");
	await call("POST", "/Groups", { schemas: [groupSchema] }, "Groups, no name");
	await call("GET", "/Groups");
	await call("GET", `/Groups?filter=${encodeURIComponent('displayName eq "Engineers"')}&excludedAttributes=members`, undefined, "Groups, filtered");
	await call("GET", `/Groups/${created.id}`);
	const patch = (label: string, ...Operations: unknown[]) => call("PATCH", `/Groups/${created.id}`, { schemas: [patchSchema], Operations }, `Groups/x, ${label}`);
	await patch("add a member", { op: "add", path: "members", value: [{ value: ids[1] }] });
	await patch("add again", { op: "add", path: "members", value: [{ value: ids[1] }] });
	await patch("remove a member", { op: "remove", path: `members[value eq "${ids[0]}"]` });
	await patch("rename", { op: "replace", value: { displayName: "Builders" } });
	await patch("remove all", { op: "remove", path: "members" });
	await call("PUT", `/Groups/${created.id}`, { schemas: [groupSchema], displayName: "Everyone", members: ids.map((value) => ({ value })) });
	await call("GET", `/Users/${ids[0]}`);
	t.status(await call("DELETE", `/Users/${ids[0]}`), 204);
	await call("GET", `/Groups/${created.id}`, undefined, "Groups/x after a member is deleted");
	t.status(await call("DELETE", `/Groups/${created.id}`), 204);
	await call("GET", `/Groups/${created.id}`, undefined, "Groups/x after deletion");
});

scenario("scim", "decommission a connection", async (t) => {
	const call = directory(t);
	t.status(await call("POST", "/Users", person("ada@example.com")), 201);
	await t.call("reconcileSCIMProjection", { body: { provisioningDomainId: "directory" } });
	await t.call("decommissionSCIMConnection", { body: { connectionId: "directory" } });
	await call("GET", "/Users", undefined, "Users after decommissioning");
	t.observe("users left", (await t.db.rows("user")).length);
});

scenario("scim-managed", "connections and credentials", async (t) => {
	const expiresAt = new Date(t.now() + 30 * 86_400_000).toISOString();
	const body = { actorId: "admin", creationRequestId: "creation-request-0001", provisioningDomainId: "acme", scopes: ["scim.users.read", "scim.users.write"], expiresAt };
	const created = await t.call("createSCIMManagedConnection", { body });
	t.status(created, 200);
	await t.call("createSCIMManagedConnection", { body });
	const connectionId = created.body.connection.connectionId;
	const token = created.body.credential?.token ?? created.body.token;
	t.observe("shape", { connection: typeof connectionId, token: typeof token });
	await directory(t, token)("POST", "/Users", person("ada@example.com"));
	await directory(t, token)("GET", "/Groups", undefined, "Groups without the scope");
	const reference = { provisioningDomainId: "acme", connectionId };
	await t.call("getSCIMManagedConnection", { body: reference });
	await t.call("listSCIMManagedConnections", { body: { provisioningDomainId: "acme" } });
	const rotated = await t.call("rotateSCIMManagedCredential", { body: { ...reference, actorId: "admin", scopes: ["scim.users.read"], expiresAt } });
	await t.call("rotateSCIMManagedCredential", { body: { ...reference, actorId: "admin", scopes: ["scim.users.read"], expiresAt } });
	const second = rotated.body.credential ?? rotated.body;
	if (second?.credentialId) await t.call("revokeSCIMManagedCredential", { body: { ...reference, actorId: "admin", credentialId: second.credentialId } });
	if (second?.token) await directory(t, second.token)("GET", "/Users", undefined, "Users with a revoked credential");
	await t.call("listSCIMManagedConnectionEvents", { body: reference });
	await t.call("decommissionSCIMManagedConnection", { body: { ...reference, actorId: "admin" } });
	await directory(t, token)("GET", "/Users", undefined, "Users after decommissioning");
	await t.call("getSCIMManagedConnection", { body: { provisioningDomainId: "acme", connectionId: "unknown" } });
});

scenario("stripe", "customer, checkout, webhook, portal, cancel", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	await t.mail("stripe-customer");
	const upgrade = (json: Record<string, unknown>, label?: string) => browser.request("/subscription/upgrade", { json: { plan: "starter", successUrl: "/success", cancelUrl: "/pricing", ...json }, label });
	const checkout = t.status(await upgrade({ metadata: { source: "test" } }), 200).body;
	t.check(checkout.url?.startsWith("https://checkout.stripe.com"), "a checkout page");
	const session = [...t.world.stripe.sessions.values()].at(-1)!;
	const subscription = t.world.stripe.pay(session.id);
	const send = (type: string, object: unknown, label = type, ...signing: [string?, number?]) => {
		const { body, headers } = t.world.stripe.event(type, object as any, ...signing);
		return t.browser().request("/stripe/webhook", { method: "POST", body, headers: { ...machine, ...headers }, label: `webhook ${label}` });
	};
	t.status(await send("checkout.session.completed", session), 200);
	await t.mail("subscription-complete");
	await browser.request("/subscription/list");
	await send("customer.subscription.updated", subscription, "wrong secret", "whsec_other");
	await send("customer.subscription.updated", subscription, "old signature", "whsec_test", -3600);
	await t.browser().request("/stripe/webhook", { json: {}, label: "webhook without signature" });
	await browser.open(`/subscription/success?callbackURL=${encodeURIComponent("/success")}&checkoutSessionId=${session.id}`);
	await upgrade({}, "same plan again");
	await upgrade({ plan: "pro" }, "another plan");
	await upgrade({ plan: "unknown" }, "unknown plan");
	await upgrade({ successUrl: "https://evil.example.net" }, "foreign url");
	await browser.request("/subscription/billing-portal", { json: { returnUrl: "/account" } });
	await browser.request("/subscription/cancel", { json: { returnUrl: "/account" } });
	Object.assign(subscription, { cancel_at_period_end: true, canceled_at: Math.floor(t.now() / 1000) });
	t.status(await send("customer.subscription.updated", subscription), 200);
	await browser.request("/subscription/list", { label: "after the cancellation" });
	await browser.request("/subscription/restore", { json: {} });
	Object.assign(subscription, { status: "canceled", ended_at: Math.floor(t.now() / 1000) });
	t.status(await send("customer.subscription.deleted", subscription), 200);
	await browser.request("/subscription/list", { label: "after the end" });
	await browser.request("/subscription/cancel", { json: { returnUrl: "/account" }, label: "nothing to cancel" });
	await browser.request("/subscription/restore", { json: {}, label: "nothing to restore" });
	await t.browser().request("/subscription/list");
	await t.browser().request("/subscription/upgrade", { json: { plan: "starter", successUrl: "/", cancelUrl: "/" } });
});

scenario("stripe", "trial, annual price and changed email", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	t.status(await browser.request("/subscription/upgrade", { json: { plan: "pro", successUrl: "/success", cancelUrl: "/pricing" } }), 200);
	const session = [...t.world.stripe.sessions.values()].at(-1)!;
	const subscription = t.world.stripe.pay(session.id);
	const { body, headers } = t.world.stripe.event("checkout.session.completed", session);
	await t.browser().request("/stripe/webhook", { method: "POST", body, headers: { ...machine, ...headers }, label: "webhook" });
	await browser.request("/subscription/list");
	const created = t.world.stripe.event("customer.subscription.created", { ...subscription, id: "sub_external" });
	await t.browser().request("/stripe/webhook", { method: "POST", body: created.body, headers: { ...machine, ...created.headers }, label: "webhook for an unknown subscription" });
	const other = t.browser();
	await t.signUp(other, "bob@example.com");
	await other.request("/subscription/upgrade", { json: { plan: "starter", annual: true, successUrl: "/success", cancelUrl: "/pricing", seats: 3, disableRedirect: true } });
	t.world.on("api.stripe.com", () => ({ status: 500, json: { error: { type: "api_error", message: "down" } } }));
	await other.request("/subscription/upgrade", { json: { plan: "starter", successUrl: "/success", cancelUrl: "/pricing" }, label: "stripe is down" });
	await t.browser().request("/sign-up/email", { json: { email: "carol@example.com", password, name: "Carol" }, label: "sign-up while stripe is down" });
});

scenario("stripe-organization", "organization subscriptions and seats", async (t) => {
	const owner = t.browser();
	await t.signUp(owner);
	const organization = t.data(await owner.client.organization.create({ name: "Acme", slug: "acme" }));
	const upgrade = (browser: Browser, label: string) => browser.request("/subscription/upgrade", { json: { plan: "team", customerType: "organization", referenceId: organization.id, successUrl: "/success", cancelUrl: "/pricing" }, label });
	t.status(await upgrade(owner, "owner upgrades"), 200);
	const session = [...t.world.stripe.sessions.values()].at(-1)!;
	t.world.stripe.pay(session.id);
	const { body, headers } = t.world.stripe.event("checkout.session.completed", session);
	await t.browser().request("/stripe/webhook", { method: "POST", body, headers: { ...machine, ...headers }, label: "webhook" });
	const bob = t.browser();
	const { user } = await t.signUp(bob, "bob@example.com");
	await t.call("addMember", { body: { userId: user.id, organizationId: organization.id, role: "member" } });
	t.data(await owner.client.organization.update({ organizationId: organization.id, data: { name: "Acme Inc" } }));
	await owner.request("/subscription/list", { query: { customerType: "organization", referenceId: organization.id } });
	const eve = t.browser();
	await t.signUp(eve, "eve@example.com");
	await upgrade(eve, "a stranger upgrades");
	await owner.request("/subscription/billing-portal", { json: { customerType: "organization", referenceId: organization.id, returnUrl: "/account" } });
	t.data(await owner.client.organization.removeMember({ memberIdOrEmail: "bob@example.com", organizationId: organization.id }));
	await owner.request("/organization/delete", { json: { organizationId: organization.id }, label: "delete with an active subscription" });
});
