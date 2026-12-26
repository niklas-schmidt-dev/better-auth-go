import { createHash } from "node:crypto";
import { createLocalJWKSet, jwtVerify } from "jose";
import { Authenticator, totp } from "../src/authenticator.ts";
import { decideDevice } from "../src/flows.ts";
import { interop, password } from "../src/scenario.ts";
import { SAMLIdentityProvider } from "../src/world/saml.ts";

// t.first and t.second are two servers with one database, one secret and one
// base URL. Every scenario runs in both directions.

interop("basic", "sessions, passwords and user changes", async (t) => {
	const a = t.first.browser();
	const { user, token } = await t.signUp(a);
	const b = t.second.take(a);
	t.check(t.data(await b.client.getSession()).session.token === token, "the second server accepts the session");
	const fresh = t.second.browser();
	t.data(await fresh.client.signIn.email({ email: "ada@example.com", password }));
	t.data(await fresh.client.updateUser({ name: "Countess", image: "https://app.example.com/c.png" }));
	t.check(t.data(await a.client.getSession()).user.name === "Countess", "the first server sees the change");
	t.data(await fresh.client.changePassword({ currentPassword: password, newPassword: "a new password", revokeOtherSessions: true }));
	t.check(t.data(await a.client.getSession()) === null, "revoked by the second server");
	t.data(await a.client.signIn.email({ email: "ada@example.com", password: "a new password", rememberMe: false }));
	t.data(await t.second.take(a).client.getSession());
	t.check(t.data(await a.client.listSessions()).length === 2, "sessions of both servers");
	t.data(await t.second.take(a).client.signOut());
	t.check(t.data(await a.client.getSession()) === null, "signed out by the second server");
	t.data(await fresh.client.deleteUser({}));
	t.check(!(await t.db.row("user", { id: user.id })), "deleted");
});

interop("basic", "mails sent by one server", async (t) => {
	const a = t.first.browser();
	await t.signUp(a);
	t.data(await a.client.sendVerificationEmail({ email: "ada@example.com" }));
	const b = t.second.take(a);
	t.status(await b.open((await t.mail("verification-email")).url), 302);
	t.check(t.data(await a.client.getSession()).user.emailVerified, "verified by the second server");
	t.data(await a.client.requestPasswordReset({ email: "ada@example.com", redirectTo: "/reset" }));
	const reset = await t.mail("reset-password");
	t.status(await b.open(reset.url), 302);
	t.data(await b.client.resetPassword({ newPassword: "a new password", token: reset.token }));
	t.data(await t.first.browser().client.signIn.email({ email: "ada@example.com", password: "a new password" }));
	t.data(await a.client.changeEmail({ newEmail: "byron@example.com" }));
	t.status(await b.open((await t.mail("verification-email", (m) => m.to === "byron@example.com")).url), 302);
	t.check(t.data(await a.client.getSession()).user.email === "byron@example.com", "changed by the second server");
});

for (const strategy of ["compact", "jwt", "jwe"]) {
	interop(`cookie-cache-${strategy}`, "cookie cache", async (t) => {
		const a = t.first.browser();
		await t.signUp(a);
		await t.db.update("user", { name: "Changed" }, { email: "ada@example.com" });
		const b = t.second.take(a);
		t.check(t.data(await b.client.getSession()).user.name === "Ada Lovelace", "the second server trusts the cookie of the first");
		t.data(await b.client.getSession({ query: { disableCookieCache: true } }));
		const back = b.clone();
		await t.db.update("user", { name: "Again" }, { email: "ada@example.com" });
		t.check(t.data(await t.first.browser().client.getSession()) === null, "nothing leaks");
		t.check(t.data(await back.client.getSession()).user.name === "Changed", "its own cookie works too");
	});
}

interop("additional-fields", "column types", async (t) => {
	const a = t.first.browser();
	t.data(await a.client.signUp.email({ email: "ada@example.com", password, name: "Ada", plan: "pro", age: 36, newsletter: false, birthday: "1815-12-10T00:00:00.000Z", tags: ["math", "poetry"], settings: { theme: "dark", nested: [1, null] } }));
	const b = t.second.take(a);
	const { user } = t.data(await b.client.getSession());
	t.check(user.age === 36 && user.newsletter === false && user.tags.length === 2, "read as written");
	t.data(await b.client.updateUser({ age: 37, tags: ["x"], birthday: "1816-01-01T00:00:00.000Z", settings: { theme: "light" } }));
	t.check(t.data(await a.client.getSession()).user.tags[0] === "x", "and back");
});

interop("social", "state of one server, callback on the other", async (t) => {
	const a = t.first.browser();
	const { url } = t.data(await a.client.signIn.social({ provider: "google", callbackURL: "/dashboard" }));
	const b = t.second.take(a);
	t.check((await b.open(t.world.idp.approve(url))).location === "/dashboard", "signed in on the second server");
	const [account] = t.data(await b.client.listAccounts());
	await t.advance("2h");
	const back = t.second.take(b);
	t.data(await back.client.getAccessToken({ accountId: account.id }));
});

for (const config of ["social-linking", "secure"]) {
	interop(config, "encrypted provider tokens", async (t) => {
		const a = t.first.browser();
		const { url } = t.data(await a.client.signIn.social({ provider: "google", callbackURL: "/dashboard" }));
		await a.open(t.world.idp.approve(url));
		const b = t.second.take(a);
		const [account] = t.data(await b.client.listAccounts());
		t.check(t.data(await b.client.getAccessToken({ accountId: account.id })).accessToken === "access-token-2", "decrypted");
		await t.advance("2h");
		const refreshed = t.data(await b.client.getAccessToken({ accountId: account.id })).accessToken;
		t.check(t.data(await a.client.getAccessToken({ accountId: account.id })).accessToken === refreshed, "and encrypted for the first server");
	});
}

interop("social-nonce", "issued nonces", async (t) => {
	const { nonce } = t.status(await t.first.browser().request("/id-token/nonce", { json: { provider: "google" } }), 200).body;
	const json = { provider: "google", idToken: { token: await t.world.idp.idToken("google-id", { ...t.world.idp.claims, nonce }, "https://accounts.google.com"), nonce } };
	const b = t.second.browser();
	t.status(await b.request("/sign-in/social", { json }), 200);
	t.check(t.data(await b.client.getSession()).user.email === "idp.user@example.com", "the second server accepts the nonce");
	t.status(await t.first.browser().request("/sign-in/social", { json }), 400);
});

interop("social-cookie-state", "encrypted cookies", async (t) => {
	const a = t.first.browser();
	const { url } = t.data(await a.client.signIn.social({ provider: "google", callbackURL: "/dashboard" }));
	const b = t.second.take(a);
	t.check((await b.open(t.world.idp.approve(url))).location === "/dashboard", "the state cookie is readable");
	const c = b.clone();
	t.status(await c.request("/get-access-token", { json: { useAccountCookie: true } }), 200);
});

interop("stateless", "sessions in cookies", async (t) => {
	const a = t.first.browser();
	const { url } = t.data(await a.client.signIn.social({ provider: "google", callbackURL: "/dashboard" }));
	await a.open(t.world.idp.approve(url));
	const b = t.second.take(a);
	t.check(t.data(await b.client.getSession()).user.email === "idp.user@example.com", "the cookie is enough");
	t.status(await b.request("/get-access-token", { json: { useAccountCookie: true } }), 200);
	t.data(await b.client.updateUser({ name: "Renamed" }));
	t.check(t.data(await b.client.getSession()).user.name === "Renamed", "renewed");
});

interop("secondary-storage", "sessions in redis", async (t) => {
	const a = t.first.browser();
	await t.signUp(a);
	const b = t.second.take(a);
	t.data(await b.client.updateUser({ name: "Countess" }));
	t.check(t.data(await a.client.getSession()).user.name === "Countess", "the stored session is updated");
	t.data(await t.second.browser().client.signIn.email({ email: "ada@example.com", password }));
	t.check(t.data(await a.client.listSessions()).length === 2, "the index has both");
	t.data(await b.client.revokeSessions());
	t.check(t.data(await a.client.getSession()) === null, "revoked");
});

interop("rate-limit-database", "shared counters", async (t) => {
	const wrong = { json: { email: "nobody@example.com", password: "wrong password" } };
	const [a, b] = [t.first.browser(), t.second.browser()];
	t.status(await a.request("/sign-in/email", wrong), 401);
	t.status(await b.request("/sign-in/email", wrong), 401);
	t.status(await a.request("/sign-in/email", wrong), 401);
	t.status(await b.request("/sign-in/email", wrong), 429);
});

interop("two-factor", "secrets, backup codes and trusted devices", async (t) => {
	await t.freshCodes();
	const a = t.first.browser();
	await t.signUp(a);
	const { totpURI, backupCodes } = t.data(await a.client.twoFactor.enable({ password }));
	const b = t.second.take(a);
	t.data(await b.client.twoFactor.verifyTotp({ code: totp(totpURI, t.now()) }));
	const c = t.first.browser();
	t.check(t.data(await c.client.signIn.email({ email: "ada@example.com", password })).twoFactorRedirect, "second factor");
	const d = t.second.take(c);
	t.data(await d.client.twoFactor.verifyTotp({ code: totp(totpURI, t.now()), trustDevice: true }));
	t.data(await d.client.signOut());
	const e = t.first.browser();
	for (const [name, entry] of d.jar) e.jar.set(name, entry);
	t.check(!t.data(await e.client.signIn.email({ email: "ada@example.com", password })).twoFactorRedirect, "the first server trusts the device");
	const f = t.first.browser();
	t.data(await f.client.signIn.email({ email: "ada@example.com", password }));
	t.data(await t.second.take(f).client.twoFactor.verifyBackupCode({ code: backupCodes[0] }));
	const g = t.second.browser();
	t.data(await g.client.signIn.email({ email: "ada@example.com", password }));
	t.data(await g.client.twoFactor.sendOtp());
	const { otp } = await t.mail("two-factor-otp");
	const h = t.first.browser();
	for (const [name, entry] of g.jar) h.jar.set(name, entry);
	t.data(await h.client.twoFactor.verifyOtp({ code: otp }));
});

interop("magic-link-strict", "hashed tokens", async (t) => {
	await t.signUp(t.first.browser());
	t.data(await t.first.browser().client.signIn.magicLink({ email: "ada@example.com", callbackURL: "/dashboard" }));
	const b = t.second.browser();
	await b.open((await t.mail("magic-link")).url);
	t.check(t.data(await b.client.getSession()), "signed in on the second server");
});

for (const config of ["email-otp", "email-otp-encrypted"]) {
	interop(config, "one-time codes", async (t) => {
		t.data(await t.first.browser().client.emailOtp.sendVerificationOtp({ email: "ada@example.com", type: "sign-in" }));
		t.data(await t.second.browser().client.signIn.emailOtp({ email: "ada@example.com", otp: (await t.mail("otp")).otp }));
	});
}

interop("phone-number", "one-time codes", async (t) => {
	t.data(await t.first.browser().client.phoneNumber.sendOtp({ phoneNumber: "+491701234567" }));
	t.data(await t.second.browser().client.phoneNumber.verify({ phoneNumber: "+491701234567", code: (await t.mail("phone-otp")).otp }));
});

interop("api-key", "hashed keys", async (t) => {
	const a = t.first.browser();
	await t.signUp(a);
	const { key, id } = t.data(await a.client.apiKey.create({ name: "ci", metadata: { env: "prod" }, expiresIn: 86_400 }));
	const verified = await t.second.call("verifyApiKey", { body: { key } });
	t.check(verified.body.valid, "valid on the second server");
	t.status(await t.second.browser().request("/get-session", { headers: { "x-api-key": key } }), 200);
	t.data(await t.second.take(a).client.apiKey.update({ keyId: id, enabled: false }));
	t.check((await t.first.call("verifyApiKey", { body: { key } })).body.valid === false, "disabled for both");
});

for (const config of ["jwt", "jwt-options"]) {
	interop(config, "signing keys", async (t) => {
		const a = t.first.browser();
		await t.signUp(a);
		const first = t.data(await a.client.token()).token;
		const b = t.second.take(a);
		const second = t.data(await b.client.token()).token;
		const path = config === "jwt" ? "/jwks" : "/.well-known/jwks.json";
		const jwks = (await b.request(path)).body;
		t.check(jwks.keys.length === 1, "the second server uses the stored key");
		for (const token of [first, second]) await jwtVerify(token, createLocalJWKSet(jwks), { currentDate: new Date(t.now()) });
		if (config === "jwt") t.check((await t.second.call("verifyJWT", { body: { token: first } })).body.payload, "verified by the second server");
	});
}

interop("passkey", "credentials and challenges", async (t) => {
	const a = t.first.browser();
	await t.signUp(a);
	const device = new Authenticator();
	const options = t.status(await a.request("/passkey/generate-register-options"), 200).body;
	const b = t.second.take(a);
	t.status(await b.request("/passkey/verify-registration", { json: { response: device.create(options), name: "laptop" } }), 200);
	const c = t.first.browser();
	const challenge = t.status(await c.request("/passkey/generate-authenticate-options"), 200).body;
	const d = t.second.take(c);
	t.status(await d.request("/passkey/verify-authentication", { json: { response: device.get(challenge) } }), 200);
	const e = t.first.browser();
	const again = t.status(await e.request("/passkey/generate-authenticate-options"), 200).body;
	t.status(await e.request("/passkey/verify-authentication", { json: { response: device.get(again) } }), 200);
});

interop("organization-full", "organizations, roles and invitations", async (t) => {
	const a = t.first.browser();
	await t.signUp(a);
	const organization = t.data(await a.client.organization.create({ name: "Acme", slug: "acme", metadata: { plan: "pro" } }));
	const b = t.second.take(a);
	t.check(JSON.stringify(t.data(await b.client.organization.getFullOrganization()).metadata).includes("pro"), "metadata is readable");
	t.data(await b.client.organization.createRole({ role: "auditor", permission: { project: ["create"] } }));
	t.data(await b.client.organization.inviteMember({ email: "bob@example.com", role: "auditor" }));
	const { id } = await t.mail("invitation");
	const bob = t.first.browser();
	await t.signUp(bob, "bob@example.com", "Bob");
	t.data(await bob.client.organization.acceptInvitation({ invitationId: id }));
	t.data(await bob.client.organization.setActive({ organizationId: organization.id }));
	t.check(t.data(await bob.client.organization.hasPermission({ permissions: { project: ["create"] } })).success, "a role made by the second server");
});

interop("one-time-token", "tokens", async (t) => {
	const a = t.first.browser();
	await t.signUp(a);
	const { token } = t.data(await a.client.oneTimeToken.generate());
	t.data(await t.second.browser().client.oneTimeToken.verify({ token }));
});

interop("device-authorization", "codes", async (t) => {
	const device = t.first.browser();
	const code = t.data(await device.client.device.code({ client_id: "tv" }));
	const phone = t.second.browser();
	await t.signUp(phone);
	t.status(await phone.request("/device", { query: { user_code: code.user_code } }), 200);
	t.data(await phone.client.device.approve({ userCode: code.user_code }));
	t.status(await device.request("/device/token", { json: { grant_type: "urn:ietf:params:oauth:grant-type:device_code", device_code: code.device_code, client_id: "tv" } }), 200);
});

interop("oauth-device", "codes and tokens", async (t) => {
	const machine = { origin: null, "sec-fetch-site": null, "sec-fetch-mode": null, "sec-fetch-dest": null };
	const grant_type = "urn:ietf:params:oauth:grant-type:device_code";
	const admin = t.first.browser();
	await t.signUp(admin, "root@example.com");
	const { client_id } = t.status(await t.first.call("adminCreateOAuthClient", { headers: admin.session, body: { token_endpoint_auth_method: "none", grant_types: [grant_type, "refresh_token"], application_type: "native" } }), 201).body;
	const code = t.status(await t.first.browser().request("/device/code", { form: { client_id, scope: "openid offline_access" }, headers: machine }), 200).body;
	const phone = t.second.browser();
	await t.signUp(phone);
	await decideDevice(t, phone, code.user_code);
	const tokens = t.status(await t.second.browser().request("/oauth2/token", { form: { grant_type, client_id, device_code: code.device_code }, headers: machine }), 200).body;
	t.status(await t.first.browser().request("/oauth2/token", { form: { grant_type: "refresh_token", client_id, refresh_token: tokens.refresh_token }, headers: machine }), 200);
});

interop("oauth-proxy", "a preview and production on different servers", async (t) => {
	const preview = t.first.browser();
	const { url } = t.data(await preview.client.signIn.social({ provider: "google", callbackURL: "/dashboard" }));
	const callback = new URL(t.world.idp.approve(url));
	const handoff = await t.second.browser().request(`http://localhost:3000${callback.pathname}${callback.search}`, { headers: { host: "auth.example.com", "x-forwarded-proto": "https" }, label: "callback on production" });
	t.check((await preview.open(handoff.location!, { label: "profile on the preview" })).location === "/dashboard", "signed in");
});

interop("oauth-provider", "authorization code flow", async (t) => {
	const verifier = "verifier-0123456789-0123456789-0123456789-abc";
	const redirect_uri = "https://client.example.com/callback";
	const machine = { origin: null, "sec-fetch-site": null, "sec-fetch-mode": null, "sec-fetch-dest": null };
	const client = t.status(await t.first.browser().request("/oauth2/register", { json: { client_name: "App", redirect_uris: [redirect_uri], grant_types: ["authorization_code", "refresh_token"] }, headers: machine }), 201).body;
	const authorization = `Basic ${Buffer.from(`${client.client_id}:${client.client_secret}`).toString("base64")}`;
	await t.signUp(t.first.browser());
	const a = t.first.browser();
	const login = await a.open(`/oauth2/authorize?${new URLSearchParams({ response_type: "code", client_id: client.client_id, redirect_uri, scope: "openid offline_access", state: "s", code_challenge: createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256" })}`);
	const query = (url: string) => new URL(url, "http://localhost:3000").search.slice(1);
	const b = t.second.take(a);
	const consent = t.status(await b.request("/sign-in/email", { json: { email: "ada@example.com", password, oauth_query: query(login.location!) } }), 200);
	const c = t.first.browser();
	for (const [name, entry] of b.jar) c.jar.set(name, entry);
	const done = t.status(await c.request("/oauth2/consent", { json: { accept: true, oauth_query: query(consent.body.url) } }), 200);
	const code = new URL(done.body.url).searchParams.get("code")!;
	const tokens = t.status(await t.second.browser().request("/oauth2/token", { form: { grant_type: "authorization_code", code, redirect_uri, code_verifier: verifier }, headers: { ...machine, authorization } }), 200).body;
	t.check((await t.first.browser().request("/oauth2/introspect", { form: { token: tokens.access_token }, headers: { ...machine, authorization } })).body.active, "the first server knows the token");
	t.status(await t.first.browser().request("/oauth2/token", { form: { grant_type: "refresh_token", refresh_token: tokens.refresh_token }, headers: { ...machine, authorization } }), 200);
});

interop("sso-saml", "providers, requests and relay state", async (t) => {
	const admin = t.first.browser();
	await t.signUp(admin, "root@example.com");
	const saml = t.world.saml;
	const audience = "http://localhost:3000/saml";
	t.status(await admin.request("/sso/register", { json: { providerId: "saml", issuer: audience, domain: "example.com", samlConfig: { entryPoint: saml.ssoURL, cert: saml.certificate, callbackUrl: "http://localhost:3000/dashboard", audience, wantAssertionsSigned: true, idpMetadata: { metadata: saml.metadata }, spMetadata: { entityID: audience }, mapping: { email: "email", firstName: "firstName", lastName: "lastName" } } } }), 200);
	const acs = "http://localhost:3000/api/auth/sso/saml2/sp/acs/saml";
	const { url } = t.status(await t.second.browser().request("/sign-in/sso", { json: { providerId: "saml", callbackURL: "/dashboard" } }), 200).body;
	const request = SAMLIdentityProvider.request(url);
	const browser = t.first.browser();
	const reply = await browser.request(acs, { form: { SAMLResponse: saml.respond({ acs, audience, inResponseTo: request.id }), RelayState: request.relayState! }, headers: { origin: "https://saml.example.com", "sec-fetch-site": "cross-site" } });
	t.check(reply.location?.includes("/dashboard"), `signed in, got ${reply.location}`);
});

interop("scim", "provisioned users", async (t) => {
	const headers = { origin: null, authorization: "Bearer scim-token-0123456789abcdef0123456789abcdef", "content-type": "application/scim+json" };
	const schemas = ["urn:ietf:params:scim:schemas:core:2.0:User"];
	const created = t.status(await t.first.browser().request("/scim/v2/Users", { json: { schemas, userName: "ada@example.com", emails: [{ value: "ada@example.com", primary: true }], externalId: "e1", title: "Analyst" }, headers }), 201).body;
	t.status(await t.second.browser().request(`/scim/v2/Users/${created.id}`, { headers, label: "read" }), 200);
	t.status(await t.second.browser().request(`/scim/v2/Users/${created.id}`, { method: "PATCH", json: { schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], Operations: [{ op: "replace", path: "active", value: false }] }, headers, label: "patch" }), 200);
	t.check(t.status(await t.first.browser().request(`/scim/v2/Users/${created.id}`, { headers, label: "read again" }), 200).body.active === false, "deactivated for both");
});
