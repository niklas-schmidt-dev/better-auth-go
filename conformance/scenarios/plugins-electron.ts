import { createHash } from "node:crypto";
import type { Browser, Reply } from "../src/browser.ts";
import { type Context, interop, password, scenario } from "../src/scenario.ts";

// An Electron app that waits while its user signs in with several requests.

const verifier = "verifier-verifier-verifier-verifier-verifier-01";
const challenge = createHash("sha256").update(verifier).digest("base64url");
const email = "ada@example.com";

const asked = (state = "app-state") => ({ client_id: "desktop", code_challenge: challenge, state });
const start = (browser: Browser, label: string, { query = asked() as Record<string, string>, as = email } = {}) => browser.request("/sign-in/email", { json: { email: as, password }, query, label });

const exchange = async (t: Context, code: string | undefined, label: string, state = "app-state") =>
	t.browser().request("/electron/token", { json: { token: code ?? "none", state, code_verifier: verifier }, label });

const codeOf = (reply: Reply) => reply.body.electron_authorization_code as string | undefined;
// The cookie with the code has the id of the app as its name.
const cookieOf = (reply: Reply, name: string) => reply.cookies.find((c) => c.name === `better-auth.${name}`);

/** Creates a user who needs a second factor. */
async function enroll(t: Context, address = email) {
	const browser = t.browser();
	await t.signUp(browser, address);
	t.data(await browser.client.twoFactor.enable({ password, method: "otp" }));
	const { backupCodes } = t.data(await browser.client.twoFactor.enable({ password }));
	return backupCodes as string[];
}

async function verify(t: Context, browser: Browser, label: string, json: Record<string, unknown> = {}) {
	t.data(await browser.client.twoFactor.sendOtp());
	const { otp } = await t.mail("two-factor-otp");
	return browser.request("/two-factor/verify-otp", { json: { code: otp, ...json }, label });
}

scenario("electron-two-factor", "a code after the second factor", async (t) => {
	await enroll(t);
	const browser = t.browser();
	const pending = t.status(await start(browser, "challenged"), 200);
	t.check(pending.body.twoFactorRedirect && !codeOf(pending), "no code yet");
	await verify(t, browser, "wrong code", { code: "xxxxxx" });
	const verified = t.status(await verify(t, browser, "right code", { trustDevice: true }), 200);
	t.status(await exchange(t, codeOf(verified), "exchange"), 200);
	await exchange(t, codeOf(verified), "used twice");

	const trusted = t.status(await start(browser, "trusted device", { query: asked("second-state") }), 200);
	t.check(codeOf(trusted), "a code at once");
	await browser.client.signOut();
	await exchange(t, codeOf(trusted), "after signing out", "second-state");
});

scenario("electron-two-factor", "a request belongs to one user", async (t) => {
	await enroll(t);
	await enroll(t, "eve@example.com");
	const browser = t.browser();
	await start(browser, "ada, for the app");
	await start(browser, "eve, without the app", { query: {}, as: "eve@example.com" });
	t.check(!codeOf(t.status(await verify(t, browser, "eve"), 200)), "no code for eve");

	const plain = t.browser();
	await start(plain, "without the app", { query: {} });
	await plain.request("/sign-in/social", { json: { provider: "google" }, query: asked(), label: "a provider that is not configured" });
	t.check(!codeOf(t.status(await verify(t, plain, "still without the app"), 200)), "no code");
});

scenario("electron-two-factor", "the end of a request", async (t) => {
	await enroll(t);
	const browser = t.browser();
	await start(browser, "challenged");
	await t.advance("121s");
	t.check(!codeOf(t.status(await verify(t, browser, "too late"), 200)), "no code");

	const patient = t.browser();
	await patient.client.signUp.email({ email: "bob@example.com", password, name: "Bob" });
	await t.db.update("user", { emailVerified: true }, { email: "bob@example.com" });
	t.status(await patient.request("/sign-in/magic-link", { json: { email: "bob@example.com" }, query: asked(), label: "ask for a link" }), 200);
	await t.advance("30s");
	const renewed = t.status(await patient.request("/update-user", { json: { name: "Robert" }, label: "something else" }), 200);
	t.check(cookieOf(renewed, "transfer_token"), "the cookie is renewed");
	await t.advance("91s");
	await patient.request("/update-user", { json: { name: "Bob" }, label: "something else, too late" });
	t.check(!cookieOf(await patient.open((await t.mail("magic-link")).url), "desktop")?.value, "no code");
});

scenario("electron-two-factor", "codes and requests from before", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const first = t.status(await start(browser, "without a second factor"), 200);
	t.check(codeOf(first), "a code");
	await start(t.browser(), "wrong password", { as: "nobody@example.com" });
	await browser.request("/sign-in/email", { json: { email, password }, query: { client_id: "other", code_challenge: challenge, state: "s" }, label: "another app" });
	await browser.request("/sign-in/email", { json: { email, password }, query: { client_id: "desktop", state: "s" }, label: "no challenge" });
	t.data(await browser.client.twoFactor.enable({ password, method: "otp" }));
	t.check(cookieOf(await start(browser, "challenged now", { query: asked("new-state") }), "desktop")?.value === "", "the earlier code is gone");
	t.data(await browser.client.twoFactor.sendOtp());
	const { otp } = await t.mail("two-factor-otp");
	t.check(cookieOf(await browser.request("/two-factor/verify-otp", { json: { code: "xxxxxx" }, label: "wrong" }), "desktop")?.value === "", "also gone after a failure");
	t.status(await browser.request("/two-factor/verify-otp", { json: { code: otp }, label: "right" }), 200);
});

scenario("electron-two-factor", "backup codes", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	t.data(await browser.client.twoFactor.enable({ password, method: "otp" }));
	const { backupCodes } = t.data(await browser.client.twoFactor.enable({ password }));
	const app = t.browser();
	await start(app, "challenged");
	const verified = t.status(await app.request("/two-factor/verify-backup-code", { json: { code: backupCodes[0] } }), 200);
	t.status(await exchange(t, codeOf(verified), "exchange"), 200);
	await start(app, "challenged again");
	await app.request("/two-factor/verify-backup-code", { json: { code: backupCodes[1], disableSession: true }, label: "no session" });
});

scenario("electron-two-factor", "a magic link", async (t) => {
	await t.signUp(t.browser());
	await t.db.update("user", { emailVerified: true }, { email });
	const browser = t.browser();
	t.status(await browser.request("/sign-in/magic-link", { json: { email, callbackURL: "/signed-in" }, query: asked() }), 200);
	const { url } = await t.mail("magic-link");
	await browser.open(url.replace(/token=[^&]*/, "token=unknown"), { label: "unknown token" });
	const opened = t.status(await browser.open(url), 302);
	const { identifier } = JSON.parse(Buffer.from(decodeURIComponent(cookieOf(opened, "desktop")!.value), "base64url").toString());
	t.status(await exchange(t, identifier, "exchange"), 200);
});

scenario("electron", "transfer a session that has ended", async (t) => {
	const browser = t.browser();
	const { user } = await t.signUp(browser);
	const first = t.status(await browser.request("/electron/transfer-user", { json: { callbackURL: "/app" }, query: asked(), label: "transfer" }), 200);
	await t.db.delete("session", { userId: user.id });
	await exchange(t, codeOf(first), "the session has ended");
	await browser.request("/electron/transfer-user", { json: {}, query: asked(), label: "signed out" });
	const eve = await t.signUp(browser, "eve@example.com");
	for (const query of [{ ...asked(), client_id: "other" }, { ...asked(), state: "" }, { ...asked(), code_challenge: "" }]) await browser.request("/electron/transfer-user", { json: {}, query, label: JSON.stringify(query) });
	await t.db.update("session", { expiresAt: new Date(Date.now() - 1000).toISOString() }, { userId: eve.user.id });
	await browser.request("/electron/transfer-user", { json: {}, query: asked(), label: "expired" });
});

interop("electron-two-factor", "both steps on different servers", async (t) => {
	const browser = t.first.browser();
	await t.signUp(browser);
	t.data(await browser.client.twoFactor.enable({ password, method: "otp" }));
	const app = t.first.browser();
	await start(app, "challenged");
	const next = t.second.take(app);
	const verified = t.status(await verify(t, next, "right code"), 200);
	t.status(await t.first.browser().request("/electron/token", { json: { token: codeOf(verified), state: "app-state", code_verifier: verifier }, label: "exchange" }), 200);
});
