import { Authenticator, totp } from "../src/authenticator.ts";
import type { Browser } from "../src/browser.ts";
import { type Context, interop, password, scenario } from "../src/scenario.ts";

const ada = { email: "ada@example.com", password };
const get = async (t: Context, browser: Browser, path: string) => t.status(await browser.request(path), 200).body;

scenario("two-factor", "setup without a code, legacy rows and passwords", async (t) => {
	const browser = t.browser();
	const { user } = await t.signUp(browser);
	const post = (path: string, json: unknown, label?: string) => browser.request(`/two-factor/${path}`, { json, label });
	await post("get-totp-uri", { password }, "no factor yet");
	await post("generate-backup-codes", { password }, "not enabled");
	await post("verify-totp", { code: "000000" }, "no factor to verify");
	await post("verify-backup-code", { code: "000000" }, "no backup codes");
	t.status(await t.call("viewBackupCodes", { body: { userId: user.id } }), 400);
	t.data(await browser.client.twoFactor.enable({ password }));
	const { totpURI } = t.data(await browser.client.twoFactor.enable({ password, issuer: "Söhne & Co" }));
	t.observe("uri", totpURI);
	for (const path of ["enable", "disable", "get-totp-uri", "generate-backup-codes"]) {
		await post(path, { password: "" }, `${path} with an empty password`);
		await post(path, { password: "x".repeat(200) }, `${path} with a long password`);
	}
	await t.db.update("twoFactor", { verified: null }, { userId: user.id });
	await post("enable", { password }, "enable over a legacy row");
	t.data(await browser.client.twoFactor.verifyTotp({ code: totp(totpURI, t.now()) }));
	t.data(await browser.client.getSession());
	await t.db.update("twoFactor", { failedVerificationCount: null }, { userId: user.id });
	const other = t.browser();
	t.data(await other.client.signIn.email(ada));
	t.error(await other.client.twoFactor.verifyTotp({ code: "wrong" }));
	await t.db.delete("account", { userId: user.id });
	await post("get-totp-uri", { password }, "without an account");
	await post("disable", { password }, "disable without an account");
});

scenario("two-factor", "enable by message", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	t.data(await browser.client.twoFactor.sendOtp());
	const { otp } = await t.mail("two-factor-otp");
	t.error(await browser.client.twoFactor.verifyOtp({ code: "wrong" }), "INVALID_CODE");
	t.data(await browser.client.twoFactor.verifyOtp({ code: otp }));
	t.data(await browser.client.getSession());
	t.data(await browser.client.twoFactor.enable({ password }));
	const other = t.browser();
	t.observe("methods", t.data(await other.client.signIn.email(ada)).twoFactorMethods);
	await other.request("/two-factor/verify-totp", { json: { code: "000000" }, label: "setup of the app is not complete" });
	t.data(await other.client.twoFactor.sendOtp());
	const code = (await t.mail("two-factor-otp")).otp;
	t.data(await browser.client.twoFactor.disable({ password }));
	await other.request("/two-factor/verify-otp", { json: { code }, label: "turned off in the meantime" });
	await other.request("/get-session");
});

scenario("two-factor", "revoked session and spent challenge", async (t) => {
	await t.freshCodes();
	const browser = t.browser();
	const { user } = await t.signUp(browser);
	const { totpURI, backupCodes } = t.data(await browser.client.twoFactor.enable({ password }));
	t.data(await browser.client.twoFactor.verifyTotp({ code: totp(totpURI, t.now()) }));
	const other = t.browser();
	t.data(await other.client.signIn.email({ ...ada, rememberMe: false }));
	const copy = other.clone();
	for (let i = 0; i < 5; i++) await other.request("/two-factor/verify-backup-code", { json: { code: "wrong" }, label: `wrong backup code ${i}` });
	await other.request("/two-factor/verify-backup-code", { json: { code: backupCodes[0] }, label: "too many attempts" });
	await copy.request("/two-factor/verify-totp", { json: { code: totp(totpURI, t.now()) }, label: "challenge is gone" });
	await copy.request("/two-factor/send-otp", { json: {}, label: "no code for a challenge that is gone" });
	const again = t.browser();
	t.data(await again.client.signIn.email(ada));
	const twin = again.clone();
	t.data(await again.client.twoFactor.verifyTotp({ code: totp(totpURI, t.now()), trustDevice: true }));
	await twin.request("/two-factor/verify-totp", { json: { code: totp(totpURI, t.now()) }, label: "challenge used twice" });
	await t.db.delete("session", { userId: user.id });
	await browser.request("/two-factor/disable", { json: { password } });
	await browser.request("/two-factor/enable", { json: { password } });
});

scenario("two-factor-messages", "only codes by message", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	await browser.request("/two-factor/enable", { json: { password } });
	await browser.request("/two-factor/get-totp-uri", { json: { password } });
	await browser.request("/two-factor/verify-totp", { json: { code: "000000" } });
	t.status(await t.call("generateTOTP", { body: { secret: "x" } }), 400);
	t.data(await browser.client.twoFactor.enable({ password, method: "otp" }));
	const other = t.browser();
	t.data(await other.client.signIn.email(ada));
	t.data(await other.client.twoFactor.sendOtp());
	const { otp } = await t.mail("two-factor-otp");
	t.check(!(await t.db.rows("verification")).some((v) => v.value.startsWith(otp)), "encrypted");
	for (let i = 0; i < 4; i++) t.error(await other.client.twoFactor.verifyOtp({ code: "wrong" }), "INVALID_CODE");
	t.data(await other.client.twoFactor.verifyOtp({ code: otp }));
	await other.request("/two-factor/verify-backup-code", { json: { code: "one" } });
});

scenario("two-factor-lenient", "users without a password", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	await browser.request("/two-factor/enable", { json: {}, label: "password still needed" });
	await browser.request("/two-factor/enable", { json: { password, method: "otp" }, label: "no messages" });
	await browser.request("/two-factor/send-otp", { json: {} });
	await t.db.delete("account", { providerId: "credential" });
	const { totpURI, backupCodes } = t.data(await browser.client.twoFactor.enable({}));
	t.check(backupCodes.length === 2, "custom codes");
	t.data(await browser.client.twoFactor.verifyTotp({ code: totp(totpURI, t.now()) }));
	await browser.request("/two-factor/get-totp-uri", { json: {} });
	await browser.request("/two-factor/get-totp-uri", { json: { password } });
	await browser.request("/two-factor/generate-backup-codes", { json: {} });
	t.data(await browser.client.twoFactor.disable({}));
});

scenario("session-plugins", "sign-in with every plugin that watches sessions", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	t.data(await browser.client.twoFactor.enable({ password, method: "otp" }));
	t.data(await browser.client.getSession());
	const other = t.browser();
	t.check(t.data(await other.client.signIn.email(ada)).twoFactorRedirect, "second factor");
	t.data(await other.client.twoFactor.sendOtp());
	const reply = t.status(await other.request("/two-factor/verify-otp", { json: { code: (await t.mail("two-factor-otp")).otp, trustDevice: true } }), 200);
	const ott = reply.headers.get("set-ott");
	t.check(ott && reply.headers.get("set-auth-token"), "both tokens");
	t.data(await other.client.getSession());
	t.data(await t.browser().client.oneTimeToken.verify({ token: ott }));
	t.check(t.data(await other.client.signIn.email(ada)).token, "trusted");
	t.data(await other.client.multiSession.listDeviceSessions());
	const machine = t.browser();
	machine.headers = { authorization: `Bearer ${reply.headers.get("set-auth-token")}` };
	await machine.request("/get-session", { label: "token of the replaced session" });
	await machine.request("/sign-in/email", { json: { ...ada, rememberMe: false }, label: "sign in with a header" });
	t.data(await other.client.twoFactor.disable({ password }));
	t.data(await other.client.signOut());
	t.observe("cookies after sign-out", [...other.jar.keys()].sort());
});

scenario("multi-session", "expired, foreign and renamed cookies", async (t) => {
	const browser = t.browser();
	const first = await t.signUp(browser);
	const second = await t.signUp(browser, "bob@example.com", "Bob");
	const name = (token: string) => `better-auth.session_token_multi-${token.toLowerCase()}`;
	await t.db.update("session", { expiresAt: new Date(t.now() - 1000) }, { token: first.token });
	await browser.request("/multi-session/list-device-sessions", { label: "one has expired" });
	await browser.request("/multi-session/set-active", { json: { sessionToken: first.token }, label: "activate the expired one" });
	const eve = t.browser();
	const other = await t.signUp(eve, "eve@example.com", "Eve");
	eve.setCookie(name(second.token), eve.cookie(name(other.token))!);
	await eve.request("/multi-session/set-active", { json: { sessionToken: second.token }, label: "own cookie under a foreign name" });
	await eve.request("/multi-session/revoke", { json: { sessionToken: second.token }, label: "revoke under a foreign name" });
	await browser.request("/get-session", { label: "the foreign session goes on" });
	const last = t.browser();
	const only = t.data(await last.client.signIn.email({ ...ada, rememberMe: false }));
	await last.request("/multi-session/revoke", { json: { sessionToken: only.token }, label: "revoke the only one" });
	await last.request("/get-session");
	await t.browser().request("/multi-session/revoke", { json: { sessionToken: second.token }, label: "signed out" });
	browser.setCookie(name(second.token), "forged.signature");
	t.data(await browser.client.signOut());
	t.observe("cookies after sign-out", [...browser.jar.keys()].length);
});

scenario("one-time-token", "expired session", async (t) => {
	const browser = t.browser();
	const { token } = await t.signUp(browser);
	const ott = t.data(await browser.client.oneTimeToken.generate()).token;
	await t.db.update("session", { expiresAt: new Date(t.now() - 1000) }, { token });
	const other = t.browser();
	await other.request("/one-time-token/verify", { json: { token: ott } });
	await other.request("/get-session");
});

scenario("bearer", "sign-in on top of a header", async (t) => {
	const { token } = await t.signUp(t.browser());
	const machine = t.browser();
	machine.headers = { authorization: `Bearer ${token}` };
	await machine.request("/sign-in/email", { json: { ...ada, rememberMe: false } });
	await machine.request("/revoke-other-sessions", { json: {} });
	await machine.request("/get-session", { headers: { authorization: `Bearer ${token}.` }, label: "dot without a signature" });
	await machine.request("/get-session", { headers: { authorization: "Bearer a.b.c" }, label: "a token of the application" });
	await machine.request("/get-session", { headers: { authorization: `Bearer %` }, label: "broken escape" });
	await machine.request("/get-session", { method: "POST", json: {} });
});

scenario("custom-session", "revoked session and wrong method", async (t) => {
	const browser = t.browser();
	const { user } = await t.signUp(browser);
	await browser.request("/get-session", { method: "POST", json: {} });
	await browser.request("/get-session?disableRefresh=true");
	await t.db.delete("session", { userId: user.id });
	await browser.request("/get-session", { label: "from the cookie cache" });
	await browser.request("/get-session?disableCookieCache=true", { label: "from the database" });
	await browser.request("/multi-session/list-device-sessions");
});

scenario("last-login-method", "failures and other cookies", async (t) => {
	const browser = t.browser();
	await browser.request("/sign-in/email", { json: ada, label: "unknown user" });
	await browser.open("/callback/google?error=access_denied&state=x", { label: "denied" });
	await t.signUp(browser);
	await browser.request("/sign-in/email", { json: { ...ada, rememberMe: false } });
	await browser.request("/get-session");
	await browser.request("/revoke-sessions", { json: {} });
});

scenario("passkey-options", "selection, extensions, algorithms and hooks", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const device = new Authenticator();
	const options = await get(t, browser, "/passkey/generate-register-options");
	t.observe("options", options);
	await get(t, browser, "/passkey/generate-register-options?authenticatorAttachment=cross-platform&context=x&name=Phone");
	const fresh = await get(t, browser, "/passkey/generate-register-options?context=note");
	const saved = t.status(await browser.request("/passkey/verify-registration", { json: { response: device.create(fresh, { userVerified: false }) } }), 200).body;
	t.check(saved.name === "Named by the server", "trimmed name");
	const second = new Authenticator("second");
	await browser.request("/passkey/verify-registration", { json: { response: second.create(await get(t, browser, "/passkey/generate-register-options"), { origin: "https://app.example.com" }), name: "  mine " }, label: "from a trusted origin" });
	const third = new Authenticator("third");
	await browser.request("/passkey/verify-registration", { json: { response: third.create(await get(t, browser, "/passkey/generate-register-options"), { origin: "https://a.preview.example.com" }), name: " " }, label: "from an origin that only a wildcard trusts" });
	await browser.request("/passkey/generate-authenticate-options");
	const other = t.browser();
	const request = await get(t, other, "/passkey/generate-authenticate-options");
	t.observe("request", request);
	t.status(await other.request("/passkey/verify-authentication", { json: { response: device.get(request, { userVerified: false, origin: "https://app.example.com" }) } }), 200);
	await browser.request("/passkey/update-passkey", { json: { id: saved.id, name: "   " } });
	await browser.request("/passkey/update-passkey", { json: { id: "", name: "x" } });
	await browser.request("/passkey/delete-passkey", { json: { id: "" } });
});

scenario("passkey-options", "damaged responses", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const device = new Authenticator();
	t.status(await browser.request("/passkey/verify-registration", { json: { response: device.create(await get(t, browser, "/passkey/generate-register-options")) } }), 200);
	const attempt = async (label: string, change: (response: any) => void) => {
		const other = t.browser();
		const response: any = device.get(await get(t, other, "/passkey/generate-authenticate-options"));
		change(response);
		await other.request("/passkey/verify-authentication", { json: { response }, label });
	};
	await attempt("no signature", (r) => delete r.response.signature);
	await attempt("signature is no ASN.1", (r) => (r.response.signature = "AAAA"));
	await attempt("signature of another length", (r) => (r.response.signature = r.response.signature.slice(0, -4)));
	await attempt("client data is no JSON", (r) => (r.response.clientDataJSON = "AAAA"));
	await attempt("client data is missing", (r) => delete r.response.clientDataJSON);
	await attempt("short authenticator data", (r) => (r.response.authenticatorData = r.response.authenticatorData.slice(0, 20)));
	await attempt("other raw id", (r) => (r.rawId = "AAAA"));
	await attempt("other type", (r) => (r.type = "password"));
	await attempt("id is a number", (r) => (r.id = 5));
	await attempt("no id", (r) => delete r.id);
	await attempt("no response", (r) => delete r.response);
	await attempt("unknown extension results", (r) => (r.clientExtensionResults = { appid: "yes", prf: 1 }));
	const register = async (label: string, change: (response: any) => void) => {
		const response: any = new Authenticator(label).create(await get(t, browser, "/passkey/generate-register-options"));
		change(response);
		await browser.request("/passkey/verify-registration", { json: { response }, label });
	};
	await register("attestation is no CBOR", (r) => (r.response.attestationObject = "AAAA"));
	await register("no attestation", (r) => delete r.response.attestationObject);
	await register("no transports", (r) => delete r.response.transports);
	await register("empty transports", (r) => (r.response.transports = []));
	await browser.request("/passkey/generate-register-options", { label: "credentials without transports" });
	await browser.request("/passkey/generate-authenticate-options", { label: "allowed credentials without transports" });
	for (const response of ["text", 5, null, []]) {
		await get(t, browser, "/passkey/generate-register-options");
		await browser.request("/passkey/verify-registration", { json: { response }, label: `response is ${JSON.stringify(response)}` });
	}
});

scenario("passkey-options", "ceremonies and sessions", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const device = new Authenticator();
	const saved = t.status(await browser.request("/passkey/verify-registration", { json: { response: device.create(await get(t, browser, "/passkey/generate-register-options")), createSession: true } }), 200).body;
	const signing = await get(t, browser, "/passkey/generate-authenticate-options");
	await browser.request("/passkey/verify-registration", { json: { response: new Authenticator("x").create({ ...signing, rp: { id: "localhost" }, user: { id: "x" } }) }, label: "register with a challenge for signing in" });
	const registering = await get(t, browser, "/passkey/generate-register-options");
	await browser.request("/passkey/verify-authentication", { json: { response: device.get({ ...registering, rpId: "localhost" }) }, label: "sign in with a challenge for registering" });
	const eve = t.browser();
	await t.signUp(eve, "eve@example.com", "Eve");
	eve.jar.set("better-auth.my-challenge", browser.jar.get("better-auth.my-challenge")!);
	const mine = await get(t, browser, "/passkey/generate-register-options");
	eve.jar.set("better-auth.my-challenge", browser.jar.get("better-auth.my-challenge")!);
	await eve.request("/passkey/verify-registration", { json: { response: new Authenticator("y").create(mine) }, label: "challenge of another user" });
	await t.db.update("passkey", { publicKey: "AAAA" }, { id: saved.id });
	const other = t.browser();
	await other.request("/passkey/verify-authentication", { json: { response: device.get(await get(t, other, "/passkey/generate-authenticate-options")) }, label: "damaged key" });
	await t.advance("2d");
	await browser.request("/passkey/generate-register-options", { label: "session is not fresh" });
	await browser.request("/passkey/list-user-passkeys", { label: "list needs no fresh session" });
});

scenario("passkey-invited", "sign up with a passkey", async (t) => {
	const browser = t.browser();
	await browser.request("/passkey/generate-register-options?context=nobody", { label: "nobody to register" });
	const device = new Authenticator();
	const options = await get(t, browser, "/passkey/generate-register-options?context=grace");
	const twin = browser.clone();
	const answer = device.create(options);
	t.status(await browser.request("/passkey/verify-registration", { json: { response: answer, createSession: true, name: "phone" } }), 200);
	await twin.request("/passkey/verify-registration", { json: { response: answer, createSession: true }, label: "used twice" });
	t.data(await browser.client.getSession());
	const other = t.browser();
	t.status(await other.request("/passkey/verify-authentication", { json: { response: device.get(await get(t, other, "/passkey/generate-authenticate-options")) } }), 200);
	const refused = t.browser();
	await refused.request("/passkey/verify-registration", { json: { response: new Authenticator("z").create(await get(t, refused, "/passkey/generate-register-options?context=refused")), createSession: true }, label: "user does not exist" });
	// What began with a session needs it until the end, and a session cannot join.
	const more = await get(t, browser, "/passkey/generate-register-options?context=other");
	const signedOut = t.browser();
	signedOut.jar.set("better-auth.better-auth-passkey", browser.jar.get("better-auth.better-auth-passkey")!);
	await signedOut.request("/passkey/verify-registration", { json: { response: new Authenticator("q").create(more) }, label: "session is missing" });
	const late = t.browser();
	const pending = await get(t, late, "/passkey/generate-register-options?context=late");
	await t.signUp(late);
	await late.request("/passkey/verify-registration", { json: { response: new Authenticator("w").create(pending) }, label: "signed in during the registration" });
});

interop("session-plugins", "tokens and cookies", async (t) => {
	const a = t.first.browser();
	const { token } = await t.signUp(a);
	const b = t.second.take(a);
	t.data(await b.client.multiSession.listDeviceSessions());
	await t.signUp(b, "bob@example.com", "Bob");
	const c = t.first.browser();
	for (const [name, entry] of b.jar) c.jar.set(name, entry);
	t.data(await c.client.multiSession.setActive({ sessionToken: token }));
	const { token: ott } = t.data(await a.client.oneTimeToken.generate());
	const machine = t.second.browser();
	const reply = t.status(await machine.request("/one-time-token/verify", { json: { token: ott } }), 200);
	const third = t.first.browser();
	third.headers = { authorization: `Bearer ${reply.headers.get("set-auth-token")}` };
	t.data(await third.client.getSession());
});

interop("passkey-invited", "registration across servers", async (t) => {
	const a = t.first.browser();
	const device = new Authenticator();
	const options = await get(t, a, "/passkey/generate-register-options?context=grace");
	t.status(await t.second.take(a).request("/passkey/verify-registration", { json: { response: device.create(options), createSession: true } }), 200);
	const signedIn = t.first.browser();
	t.status(await signedIn.request("/passkey/verify-authentication", { json: { response: device.get(await get(t, signedIn, "/passkey/generate-authenticate-options")) } }), 200);
	t.data(await t.second.take(signedIn).client.getSession());
});
