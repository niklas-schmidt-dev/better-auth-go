import { totp } from "../src/authenticator.ts";
import type { Browser } from "../src/browser.ts";
import { oneTap } from "../src/flows.ts";
import { type Context, password, scenario } from "../src/scenario.ts";
import { pwnedPassword } from "../src/world/services.ts";
import { social } from "./core-social.ts";

for (const config of ["username", "two-factor", "phone-number", "anonymous", "last-login-method-stored", "email-otp", "magic-link"]) {
	scenario(config, "schema", async (t) => {
		t.observe("structure", await t.db.structure());
	});
}

scenario("username", "sign up and in", async (t) => {
	const browser = t.browser();
	const { user } = t.data(await browser.client.signUp.email({ email: "ada@example.com", password, name: "Ada", username: "Ada_Lovelace" }));
	t.check(user.username === "ada_lovelace" && user.displayUsername === "Ada_Lovelace", "normalized, with the original for display");
	t.error(await t.browser().client.signUp.email({ email: "bob@example.com", password, name: "Bob", username: "ADA_lovelace" }), "USERNAME_IS_ALREADY_TAKEN");
	for (const username of ["ab", "a".repeat(31), "with space", "ümlaut", "dot.ok", "", "admin!"]) await t.browser().request("/sign-up/email", { json: { email: `${username.length}@example.com`, password, name: "X", username }, label: `sign-up as ${JSON.stringify(username)}` });
	const other = t.browser();
	t.data(await other.client.signIn.username({ username: "ADA_LOVELACE", password }));
	t.data(await other.client.getSession());
	t.error(await other.client.signIn.username({ username: "ada_lovelace", password: "wrong password" }), "INVALID_USERNAME_OR_PASSWORD");
	t.error(await other.client.signIn.username({ username: "nobody", password }), "INVALID_USERNAME_OR_PASSWORD");
	for (const json of [{}, { username: "ab", password }, { username: "a".repeat(31), password }, { username: "with space", password }, { username: "", password }, { username: "ada_lovelace" }, { username: "ada_lovelace", password: "" }]) await other.request("/sign-in/username", { json });
	await other.request("/sign-in/username", { json: { username: "ada_lovelace", password, rememberMe: false, callbackURL: "/dashboard" } });
});

scenario("username", "change and availability", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	t.check(t.data(await browser.client.isUsernameAvailable({ username: "ada" })).available === true, "free");
	t.data(await browser.client.updateUser({ username: "Ada", displayUsername: "The Countess" }));
	t.data(await browser.client.getSession());
	t.check(t.data(await t.browser().client.isUsernameAvailable({ username: "ADA" })).available === false, "taken");
	t.data(await browser.client.updateUser({ username: "ada" }));
	t.data(await browser.client.signUp.email({ email: "bob@example.com", password, name: "Bob", username: "bob", displayUsername: "B O B" }));
	t.error(await browser.client.updateUser({ username: "ada" }));
	t.data(await browser.client.updateUser({ displayUsername: "Only Display" }));
	t.data(await browser.client.getSession());
	for (const username of ["ab", "", "with space", null, 5]) {
		await browser.request("/update-user", { json: { username }, label: `update username ${JSON.stringify(username)}` });
		await browser.request("/is-username-available", { json: { username }, label: `available ${JSON.stringify(username)}` });
	}
});

scenario("username-rules", "limits, custom validator and verification", async (t) => {
	t.observe("structure", await t.db.structure());
	const browser = t.browser();
	for (const username of ["abcd", "abcdefghijk", "under_score", "Ada-Byron"]) await browser.request("/sign-up/email", { json: { email: `${username}@example.com`, password, name: "X", username }, label: `sign-up as ${username}` });
	await browser.request("/sign-in/username", { json: { username: "Ada-Byron", password } });
	await browser.request("/sign-in/username", { json: { username: "ada-byron", password } });
	await t.db.update("user", { emailVerified: true }, { username: "Ada-Byron" });
	t.data(await browser.client.signIn.username({ username: "Ada-Byron", password }));
	await browser.request("/update-user", { json: { username: "another" } });
	await browser.request("/update-user", { json: { name: "New" } });
	t.data(await browser.client.getSession());
});

async function enableTOTP(t: Context, browser: Browser) {
	await t.freshCodes();
	const { totpURI, backupCodes } = t.data(await browser.client.twoFactor.enable({ password }));
	t.data(await browser.client.twoFactor.verifyTotp({ code: totp(totpURI, t.now()) }));
	return { uri: totpURI as string, codes: backupCodes as string[] };
}

scenario("two-factor", "totp", async (t) => {
	await t.freshCodes();
	const browser = t.browser();
	await t.signUp(browser);
	t.error(await browser.client.twoFactor.enable({ password: "wrong password" }), "INVALID_PASSWORD");
	const { totpURI } = t.data(await browser.client.twoFactor.enable({ password }));
	t.observe("uri", totpURI);
	t.check(!t.data(await browser.client.getSession()).user.twoFactorEnabled, "not before the first code");
	await browser.client.twoFactor.verifyTotp({ code: "000000" });
	t.data(await browser.client.twoFactor.verifyTotp({ code: totp(totpURI, t.now()) }));
	t.check(t.data(await browser.client.getSession()).user.twoFactorEnabled, "enabled");
	t.data(await browser.client.twoFactor.getTotpUri({ password }));

	const other = t.browser();
	const challenge = t.data(await other.client.signIn.email({ email: "ada@example.com", password }));
	t.check(challenge.twoFactorRedirect === true, "a second factor is needed");
	t.check(t.data(await other.client.getSession()) === null, "no session yet");
	t.error(await other.client.twoFactor.verifyTotp({ code: "000000" }), "INVALID_CODE");
	t.data(await other.client.twoFactor.verifyTotp({ code: totp(totpURI, t.now()) }));
	t.check(t.data(await other.client.getSession()) !== null, "signed in");
	// Neighboring steps are accepted, others are not.
	for (const step of [-2, -1, 1, 2]) {
		const next = t.browser();
		t.data(await next.client.signIn.email({ email: "ada@example.com", password }));
		await next.request("/two-factor/verify-totp", { json: { code: totp(totpURI, t.now(), step) }, label: `code of step ${step}` });
	}
	await t.browser().request("/two-factor/verify-totp", { json: { code: "123456" } });
	t.status(await t.call("generateTOTP", { body: { secret: "conformance-secret" } }), 200);
	await other.request("/two-factor/verify-totp", { json: {} });
});

scenario("two-factor", "otp by message", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	await enableTOTP(t, browser);
	const other = t.browser();
	t.data(await other.client.signIn.email({ email: "ada@example.com", password }));
	t.data(await other.client.twoFactor.sendOtp());
	const { otp } = await t.mail("two-factor-otp");
	await other.client.twoFactor.verifyOtp({ code: "x".repeat(6) });
	t.data(await other.client.twoFactor.verifyOtp({ code: otp }));
	t.data(await other.client.getSession());
	await other.client.twoFactor.verifyOtp({ code: otp });
	const late = t.browser();
	t.data(await late.client.signIn.email({ email: "ada@example.com", password }));
	t.data(await late.client.twoFactor.sendOtp());
	const second = await t.mail("two-factor-otp");
	await t.advance("4m");
	t.error(await late.client.twoFactor.verifyOtp({ code: second.otp }));
	await t.browser().request("/two-factor/send-otp", { json: {} });
	await t.browser().request("/two-factor/send-otp", { method: "POST" });
});

scenario("two-factor", "attempts and lockout", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const { uri } = await enableTOTP(t, browser);
	const other = t.browser();
	t.data(await other.client.signIn.email({ email: "ada@example.com", password }));
	t.data(await other.client.twoFactor.sendOtp());
	await t.mail("two-factor-otp");
	for (let i = 0; i < 8; i++) await other.request("/two-factor/verify-otp", { json: { code: "000000" }, label: `wrong otp ${i}` });
	const next = t.browser();
	t.data(await next.client.signIn.email({ email: "ada@example.com", password }));
	await next.request("/two-factor/verify-totp", { json: { code: totp(uri, t.now()) }, label: "right code while locked" });
	await t.advance("16m");
	t.data(await next.client.signIn.email({ email: "ada@example.com", password }));
	t.data(await next.client.twoFactor.verifyTotp({ code: totp(uri, t.now()) }));
});

scenario("two-factor", "backup codes", async (t) => {
	const browser = t.browser();
	const { user } = await t.signUp(browser);
	const { codes } = await enableTOTP(t, browser);
	t.check(codes.length === 10, "ten codes");
	const other = t.browser();
	t.data(await other.client.signIn.email({ email: "ada@example.com", password }));
	t.error(await other.client.twoFactor.verifyBackupCode({ code: "aaaaa-bbbbb" }), "INVALID_BACKUP_CODE");
	t.data(await other.client.twoFactor.verifyBackupCode({ code: codes[0] }));
	t.data(await other.client.getSession());
	const again = t.browser();
	t.data(await again.client.signIn.email({ email: "ada@example.com", password }));
	t.error(await again.client.twoFactor.verifyBackupCode({ code: codes[0] }), "INVALID_BACKUP_CODE");
	await again.request("/two-factor/verify-backup-code", { json: { code: codes[1], disableSession: true } });
	const { backupCodes } = t.data(await browser.client.twoFactor.generateBackupCodes({ password }));
	t.check(!backupCodes.includes(codes[2]), "new codes");
	t.status(await t.call("viewBackupCodes", { body: { userId: user.id } }), 200);
	t.error(await browser.client.twoFactor.generateBackupCodes({ password: "wrong password" }), "INVALID_PASSWORD");
});

scenario("two-factor", "trusted devices", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const { uri } = await enableTOTP(t, browser);
	const other = t.browser();
	t.data(await other.client.signIn.email({ email: "ada@example.com", password }));
	t.data(await other.client.twoFactor.verifyTotp({ code: totp(uri, t.now()), trustDevice: true }));
	t.data(await other.client.signOut());
	const trusted = t.data(await other.client.signIn.email({ email: "ada@example.com", password }));
	t.check(!trusted.twoFactorRedirect && trusted.token, "no second factor on a trusted device");
	const thief = other.clone();
	thief.setCookie("better-auth.trust_device", `${other.cookie("better-auth.trust_device")}x`);
	t.check(t.data(await thief.client.signIn.email({ email: "ada@example.com", password })).twoFactorRedirect, "a forged cookie does not count");
	await t.advance("31d");
	t.check(t.data(await other.client.signIn.email({ email: "ada@example.com", password })).twoFactorRedirect, "trust expires");
	t.data(await other.client.twoFactor.verifyTotp({ code: totp(uri, t.now()) }));
	t.error(await other.client.twoFactor.disable({ password: "wrong password" }), "INVALID_PASSWORD");
	t.data(await other.client.twoFactor.disable({ password }));
	t.check(!t.data(await other.client.getSession()).user.twoFactorEnabled, "disabled");
	t.check(t.data(await t.browser().client.signIn.email({ email: "ada@example.com", password })).token, "one factor again");
});

scenario("two-factor", "with username, remember me and expired challenge", async (t) => {
	const browser = t.browser();
	t.data(await browser.client.signUp.email({ email: "ada@example.com", password, name: "Ada", username: "ada" }));
	const { uri } = await enableTOTP(t, browser);
	const other = t.browser();
	t.check(t.data(await other.client.signIn.username({ username: "ada", password, rememberMe: false })).twoFactorRedirect, "second factor");
	t.data(await other.client.twoFactor.verifyTotp({ code: totp(uri, t.now()) }));
	t.data(await other.client.getSession());
	const late = t.browser();
	t.data(await late.client.signIn.email({ email: "ada@example.com", password }));
	await t.advance("11m");
	t.error(await late.client.twoFactor.verifyTotp({ code: totp(uri, t.now()) }));
	t.error(await browser.client.twoFactor.enable({ password }), "TOTP_ALREADY_ENABLED");
	await browser.request("/two-factor/enable", { json: {} });
	await browser.request("/two-factor/enable", { json: { password, method: "otp" } });
	await browser.request("/two-factor/enable", { json: { password, method: "sms" } });
});

scenario("two-factor-variants", "other digits, storage and limits", async (t) => {
	await t.freshCodes();
	t.observe("structure", await t.db.structure());
	const browser = t.browser();
	await t.signUp(browser);
	const { totpURI, backupCodes } = t.data(await browser.client.twoFactor.enable({ password, issuer: "Other" }));
	t.observe("uri and codes", { totpURI, backupCodes });
	t.check(t.data(await browser.client.getSession()).user.twoFactorEnabled, "enabled without a code");
	const other = t.browser();
	t.data(await other.client.signIn.email({ email: "ada@example.com", password }));
	t.data(await other.client.twoFactor.sendOtp());
	const { otp } = await t.mail("two-factor-otp");
	for (let i = 0; i < 3; i++) await other.request("/two-factor/verify-otp", { json: { code: "00000000" }, label: `wrong ${i}` });
	await other.request("/two-factor/verify-otp", { json: { code: otp }, label: "right, too late" });
	const next = t.browser();
	t.data(await next.client.signIn.email({ email: "ada@example.com", password }));
	t.data(await next.client.twoFactor.verifyTotp({ code: totp(totpURI, t.now()), trustDevice: true }));
	t.data(await next.client.getSession());
	const third = t.browser();
	t.data(await third.client.signIn.email({ email: "ada@example.com", password }));
	t.data(await third.client.twoFactor.verifyBackupCode({ code: backupCodes[0] }));
	await t.db.delete("account", { providerId: "credential" });
	await browser.request("/two-factor/generate-backup-codes", { json: {} });
	await browser.request("/two-factor/disable", { json: {} });
});

scenario("magic-link", "sign up and in", async (t) => {
	const browser = t.browser();
	t.data(await browser.client.signIn.magicLink({ email: "Ada@Example.com", name: "Ada", callbackURL: "/dashboard", newUserCallbackURL: "/welcome", errorCallbackURL: "/failed", metadata: { invite: 7 } }));
	const mail = await t.mail("magic-link");
	t.check((await browser.open(mail.url)).location?.includes("/welcome"), "new user");
	const session = t.data(await browser.client.getSession());
	t.check(session.user.emailVerified, "verified");
	await browser.open(mail.url); // Used up.
	const other = t.browser();
	t.data(await other.client.signIn.magicLink({ email: "ada@example.com", callbackURL: "/dashboard", newUserCallbackURL: "/welcome" }));
	t.check((await other.open((await t.mail("magic-link")).url)).location?.includes("/dashboard"), "known user");
	t.data(await other.client.signIn.magicLink({ email: "ada@example.com" }));
	const { token } = await t.mail("magic-link");
	t.status(await other.request(`/magic-link/verify?token=${token}`), 200);
	t.data(await other.client.signIn.magicLink({ email: "ada@example.com" }));
	const late = await t.mail("magic-link");
	await t.advance("6m");
	await other.open(late.url);
	for (const path of ["/magic-link/verify", "/magic-link/verify?token=unknown", "/magic-link/verify?token=unknown&errorCallbackURL=/failed%3Fx=1", "/magic-link/verify?token=unknown&callbackURL=https%3A%2F%2Fevil.example.net", "/magic-link/verify?token=unknown&errorCallbackURL=https%3A%2F%2Fevil.example.net"]) await other.open(path, { label: `GET ${path}` });
	for (const json of [{}, { email: "bad" }, { email: "a@example.com", callbackURL: "https://evil.example.net" }, { email: "a@example.com", metadata: "x" }]) await other.request("/sign-in/magic-link", { json });
});

scenario("magic-link", "takes over an unverified account", async (t) => {
	const attacker = t.browser();
	await t.signUp(attacker);
	const browser = t.browser();
	t.data(await browser.client.signIn.magicLink({ email: "ada@example.com" }));
	await browser.open((await t.mail("magic-link")).url);
	t.data(await browser.client.getSession());
	t.data(await attacker.client.getSession());
	t.data(await browser.client.listAccounts());
	await t.browser().request("/sign-in/email", { json: { email: "ada@example.com", password } });
});

scenario("magic-link-strict", "no sign-up, hashed tokens, attempts", async (t) => {
	await t.signUp(t.browser());
	const browser = t.browser();
	t.data(await browser.client.signIn.magicLink({ email: "ada@example.com", callbackURL: "/dashboard" }));
	const { url, token } = await t.mail("magic-link");
	t.check(!(await t.db.rows("verification")).some((v) => v.identifier.includes(token) || v.value.includes(token)), "the token is not stored");
	for (let i = 0; i < 3; i++) await browser.open(url, { label: `use ${i}` });
	t.data(await browser.client.signIn.magicLink({ email: "nobody@example.com", callbackURL: "/dashboard" }));
	await browser.open((await t.mail("magic-link")).url);
	t.check((await t.db.rows("user")).length === 1, "no new user");
	t.data(await browser.client.signIn.magicLink({ email: "ada@example.com" }));
	const late = await t.mail("magic-link");
	await t.advance("61s");
	await browser.open(late.url);
});

scenario("email-otp", "sign in and up", async (t) => {
	const browser = t.browser();
	t.data(await browser.client.emailOtp.sendVerificationOtp({ email: "Ada@example.com", type: "sign-in" }));
	const { otp } = await t.mail("otp");
	t.check(/^\d{6}$/.test(otp), "six digits");
	t.error(await browser.client.emailOtp.checkVerificationOtp({ email: "ada@example.com", type: "sign-in", otp }), "USER_NOT_FOUND");
	t.error(await browser.client.signIn.emailOtp({ email: "ada@example.com", otp: "000000" }), "INVALID_OTP");
	t.data(await browser.client.signIn.emailOtp({ email: "ada@example.com", otp, name: "Ada", image: "https://app.example.com/a.png" }));
	t.data(await browser.client.getSession());
	t.error(await browser.client.signIn.emailOtp({ email: "ada@example.com", otp }), "INVALID_OTP");
	const other = t.browser();
	t.data(await other.client.emailOtp.sendVerificationOtp({ email: "ada@example.com", type: "sign-in" }));
	const { otp: next } = await t.mail("otp");
	t.data(await other.client.emailOtp.checkVerificationOtp({ email: "ada@example.com", type: "sign-in", otp: next }));
	t.data(await other.client.signIn.emailOtp({ email: "ADA@example.com", otp: next }));
	t.data(await other.client.emailOtp.sendVerificationOtp({ email: "ada@example.com", type: "sign-in" }));
	const attempts = await t.mail("otp");
	for (let i = 0; i < 4; i++) await other.request("/sign-in/email-otp", { json: { email: "ada@example.com", otp: "000000" }, label: `wrong ${i}` });
	await other.request("/sign-in/email-otp", { json: { email: "ada@example.com", otp: attempts.otp }, label: "right, too late" });
	t.data(await other.client.emailOtp.sendVerificationOtp({ email: "ada@example.com", type: "sign-in" }));
	const late = await t.mail("otp");
	await t.advance("6m");
	await other.client.signIn.emailOtp({ email: "ada@example.com", otp: late.otp });
	for (const json of [{}, { email: "bad", type: "sign-in" }, { email: "a@example.com", type: "other" }, { email: "nobody@example.com", type: "email-verification" }, { email: "nobody@example.com", type: "forget-password" }, { email: "a@example.com", type: "change-email" }]) await other.request("/email-otp/send-verification-otp", { json, label: `send ${JSON.stringify(json)}` });
});

scenario("email-otp", "verify email and reset password", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	t.data(await browser.client.emailOtp.sendVerificationOtp({ email: "ada@example.com", type: "email-verification" }));
	const { otp } = await t.mail("otp");
	t.error(await browser.client.emailOtp.verifyEmail({ email: "ada@example.com", otp: "000000" }), "INVALID_OTP");
	t.data(await browser.client.emailOtp.verifyEmail({ email: "ada@example.com", otp }));
	t.check(t.data(await browser.client.getSession()).user.emailVerified, "verified");
	t.data(await browser.client.emailOtp.requestPasswordReset({ email: "ada@example.com" }));
	const reset = await t.mail("otp");
	t.error(await browser.client.emailOtp.resetPassword({ email: "ada@example.com", otp: reset.otp, password: "short" }), "PASSWORD_TOO_SHORT");
	t.data(await browser.client.emailOtp.resetPassword({ email: "ada@example.com", otp: reset.otp, password: "a new password" }));
	t.data(await t.browser().client.signIn.email({ email: "ada@example.com", password: "a new password" }));
	await browser.request("/forget-password/email-otp", { json: { email: "ada@example.com" } });
	await browser.request("/email-otp/request-password-reset", { json: { email: "nobody@example.com" } });
	await browser.request("/email-otp/reset-password", { json: { email: "nobody@example.com", otp: "123456", password: "a new password" } });
	const created = t.status(await t.call("createVerificationOTP", { body: { email: "ada@example.com", type: "sign-in" } }), 200);
	const stored = t.status(await t.call("getVerificationOTP", { query: { email: "ada@example.com", type: "sign-in" } }), 200);
	t.check(JSON.stringify(stored.body).includes(created.body), "readable for the server");
	await t.call("getVerificationOTP", { query: { email: "nobody@example.com", type: "sign-in" } });
});

scenario("email-otp", "change email", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	await t.signUp(t.browser(), "taken@example.com");
	t.data(await browser.client.emailOtp.requestEmailChange({ newEmail: "byron@example.com" }));
	const { otp } = await t.mail("otp");
	await browser.request("/email-otp/change-email", { json: { newEmail: "other@example.com", otp } });
	t.data(await browser.client.emailOtp.changeEmail({ newEmail: "byron@example.com", otp }));
	t.check(t.data(await browser.client.getSession()).user.email === "byron@example.com", "changed");
	await browser.request("/email-otp/request-email-change", { json: { newEmail: "taken@example.com" } });
	await browser.request("/email-otp/request-email-change", { json: { newEmail: "byron@example.com" } });
	await t.browser().request("/email-otp/request-email-change", { json: { newEmail: "x@example.com" } });
});

scenario("email-otp-strict", "hashed codes, attempts, verification on sign-up", async (t) => {
	const browser = t.browser();
	t.data(await browser.client.signUp.email({ email: "ada@example.com", password, name: "Ada" }));
	const first = await t.mail("otp");
	t.check(first.otp.length === 8 && first.purpose === "email-verification", "eight digits");
	t.check(!(await t.db.rows("verification")).some((v) => v.value.includes(first.otp)), "not stored in clear");
	t.data(await browser.client.emailOtp.verifyEmail({ email: "ada@example.com", otp: first.otp }));
	t.check(t.data(await browser.client.getSession()) !== null, "signed in after verification");
	t.data(await browser.client.emailOtp.requestEmailChange({ newEmail: "byron@example.com" }).then((r: any) => ({ data: r.data ?? r.error, error: null })));
	t.data(await browser.client.emailOtp.sendVerificationOtp({ email: "ada@example.com", type: "email-verification" }));
	const current = await t.mail("otp");
	await browser.request("/email-otp/request-email-change", { json: { newEmail: "byron@example.com", otp: current.otp } });
	const box = await t.outbox();
	const change = box.findLast((m) => m.to === "byron@example.com");
	if (change) await browser.request("/email-otp/change-email", { json: { newEmail: "byron@example.com", otp: change.otp } });
	t.data(await browser.client.getSession());
	const other = t.browser();
	t.data(await other.client.emailOtp.sendVerificationOtp({ email: "nobody@example.com", type: "sign-in" }));
	await other.request("/sign-in/email-otp", { json: { email: "nobody@example.com", otp: "12345678" } });
	for (let i = 0; i < 3; i++) await other.request("/email-otp/check-verification-otp", { json: { email: "ada@example.com", type: "sign-in", otp: "00000000" }, label: `check ${i}` });
});

scenario("email-otp-encrypted", "codes are reused", async (t) => {
	const browser = t.browser();
	t.data(await browser.client.emailOtp.sendVerificationOtp({ email: "ada@example.com", type: "sign-in" }));
	const first = await t.mail("otp");
	t.data(await browser.client.emailOtp.sendVerificationOtp({ email: "ada@example.com", type: "sign-in" }));
	const second = await t.mail("otp");
	t.check(first.otp === second.otp, "the same code");
	t.check(!(await t.db.rows("verification")).some((v) => v.value.includes(first.otp)), "not stored in clear");
	t.data(await browser.client.signIn.emailOtp({ email: "ada@example.com", otp: first.otp }));
});

scenario("phone-number", "sign up, sign in, change and reset", async (t) => {
	const browser = t.browser();
	const phoneNumber = "+491701234567";
	t.data(await browser.client.phoneNumber.sendOtp({ phoneNumber }));
	const { otp } = await t.mail("phone-otp");
	await browser.client.phoneNumber.verify({ phoneNumber, code: "000000" });
	t.data(await browser.client.phoneNumber.verify({ phoneNumber, code: otp }));
	t.check(t.data(await browser.client.getSession()).user.phoneNumberVerified, "signed up");
	await browser.client.phoneNumber.verify({ phoneNumber, code: otp });
	t.data(await browser.client.phoneNumber.sendOtp({ phoneNumber: "+491707654321" }));
	const change = await t.mail("phone-otp");
	t.data(await browser.client.phoneNumber.verify({ phoneNumber: "+491707654321", code: change.otp, updatePhoneNumber: true }));
	t.data(await browser.client.getSession());
	await browser.request("/update-user", { json: { phoneNumber: "+49170000000" } });
	t.data(await browser.client.phoneNumber.requestPasswordReset({ phoneNumber: "+491707654321" }));
	const reset = await t.mail("phone-reset-otp");
	await browser.client.phoneNumber.resetPassword({ phoneNumber: "+491707654321", otp: "000000", newPassword: "a new password" });
	await browser.client.phoneNumber.resetPassword({ phoneNumber: "+491707654321", otp: reset.otp, newPassword: "short" });
	t.data(await browser.client.phoneNumber.resetPassword({ phoneNumber: "+491707654321", otp: reset.otp, newPassword: "a new password" }));
	const other = t.browser();
	t.data(await other.client.signIn.phoneNumber({ phoneNumber: "+491707654321", password: "a new password" }));
	t.data(await other.client.getSession());
	await other.client.signIn.phoneNumber({ phoneNumber: "+491707654321", password: "wrong password" });
	await other.client.signIn.phoneNumber({ phoneNumber: "+491709999999", password: "a new password" });
	await other.request("/phone-number/request-password-reset", { json: { phoneNumber: "+491709999999" } });
	for (const json of [{}, { phoneNumber: "abc" }, { phoneNumber: "0170123" }, { phoneNumber: 5 }]) await other.request("/phone-number/send-otp", { json });
	await other.request("/phone-number/verify", { json: { phoneNumber: "+491709999999", code: "123456" } });
});

scenario("phone-number", "codes consumed by the server", async (t) => {
	const phoneNumber = "+491701234567";
	t.data(await t.browser().client.phoneNumber.sendOtp({ phoneNumber }));
	const { otp } = await t.mail("phone-otp");
	await t.call("consumePhoneNumberOTP", { body: { phoneNumber, code: "000000" } });
	t.status(await t.call("consumePhoneNumberOTP", { body: { phoneNumber, code: otp } }), 200);
	await t.call("consumePhoneNumberOTP", { body: { phoneNumber, code: otp } });
});

scenario("phone-number", "taken numbers and fields on sign-up", async (t) => {
	const browser = t.browser();
	await browser.request("/sign-up/email", { json: { email: "ada@example.com", password, name: "Ada", phoneNumber: "+491701234567" } });
	const other = t.browser();
	await other.request("/sign-up/email", { json: { email: "bob@example.com", password, name: "Bob", phoneNumber: "+491701234567" } });
	await t.signUp(other, "carol@example.com");
	t.data(await other.client.phoneNumber.sendOtp({ phoneNumber: "+491701234567" }));
	const { otp } = await t.mail("phone-otp");
	await other.request("/phone-number/verify", { json: { phoneNumber: "+491701234567", code: otp, updatePhoneNumber: true } });
	t.data(await other.client.phoneNumber.sendOtp({ phoneNumber: "+491700000001" }));
	await other.request("/phone-number/verify", { json: { phoneNumber: "+491700000001", code: (await t.mail("phone-otp")).otp, disableSession: true } });
});

scenario("phone-number-strict", "short codes, attempts and verification", async (t) => {
	const browser = t.browser();
	t.error(await browser.client.signUp.email({ email: "ada@example.com", password, name: "Ada", phoneNumber: "+491701234567" }), "PHONE_NUMBER_CANNOT_BE_SET");
	await t.signUp(browser);
	await t.db.update("user", { phoneNumber: "+491701234567" }, { email: "ada@example.com" });
	const other = t.browser();
	await other.request("/sign-in/phone-number", { json: { phoneNumber: "+491701234567", password } });
	const sent = await t.mail("phone-otp");
	t.check(sent.otp.length === 4, "four digits");
	for (let i = 0; i < 3; i++) await other.request("/phone-number/verify", { json: { phoneNumber: "+491701234567", code: "xxxx" }, label: `wrong ${i}` });
	await other.request("/phone-number/verify", { json: { phoneNumber: "+491701234567", code: sent.otp }, label: "right, too late" });
	t.data(await other.client.phoneNumber.sendOtp({ phoneNumber: "+491701234567" }));
	const late = await t.mail("phone-otp");
	await t.advance("61s");
	await other.request("/phone-number/verify", { json: { phoneNumber: "+491701234567", code: late.otp }, label: "expired" });
	// The proof that the account belongs to the caller has ended with the first code.
	await other.request("/sign-in/phone-number", { json: { phoneNumber: "+491701234567", password }, label: "again" });
	t.data(await other.client.phoneNumber.verify({ phoneNumber: "+491701234567", code: (await t.mail("phone-otp")).otp }));
	t.data(await t.browser().client.signIn.phoneNumber({ phoneNumber: "+491701234567", password, rememberMe: false }));
	await other.request("/phone-number/request-password-reset", { json: { phoneNumber: "+491701234567" } });
});

scenario("anonymous", "become a real user", async (t) => {
	const browser = t.browser();
	const { user } = t.data(await browser.client.signIn.anonymous());
	t.check(user.isAnonymous !== false, "anonymous");
	t.data(await browser.client.getSession());
	await browser.request("/sign-in/anonymous", { method: "POST" }); // Already anonymous.
	t.data(await browser.client.signUp.email({ email: "ada@example.com", password, name: "Ada" }));
	await t.mail("link-account");
	t.check((await t.db.rows("user")).length === 1, "the anonymous user is deleted");
	const second = t.browser();
	t.data(await second.client.signIn.anonymous());
	await social(t, second, "google");
	t.data(await second.client.getSession());
	const third = t.browser();
	t.data(await third.client.signIn.anonymous());
	t.data(await third.client.signIn.magicLink({ email: "carol@example.com", callbackURL: "/x" }));
	await third.open((await t.mail("magic-link")).url);
	t.data(await third.client.getSession());
	const fourth = t.browser();
	t.data(await fourth.client.signIn.anonymous());
	t.data(await fourth.client.deleteAnonymousUser());
	t.check(t.data(await fourth.client.getSession()) === null, "deleted");
	await browser.request("/delete-anonymous-user", { method: "POST" });
	await t.browser().request("/delete-anonymous-user", { method: "POST" });
});

scenario("anonymous-kept", "custom name and domain", async (t) => {
	const browser = t.browser();
	t.data(await browser.client.signIn.anonymous());
	t.data(await browser.client.getSession());
	await browser.request("/delete-anonymous-user", { method: "POST" });
	t.data(await browser.client.signUp.email({ email: "ada@example.com", password, name: "Ada" }));
	t.data(await browser.client.getSession());
});

scenario("one-tap", "google credential", async (t) => {
	const browser = t.browser();
	t.status(await oneTap(t, browser), 200);
	t.data(await browser.client.getSession());
	await oneTap(t, t.browser(), {}, { label: "known user" });
	await oneTap(t, t.browser(), {}, { audience: "other", label: "other audience" });
	await oneTap(t, t.browser(), {}, { json: { idToken: "garbage" }, label: "garbage" });
	await oneTap(t, t.browser(), { email: undefined, sub: "2" }, { label: "no email" });
	await t.browser().request("/one-tap/callback", { json: {} });
	await t.signUp(t.browser());
	await oneTap(t, t.browser(), { sub: "3", email: "ada@example.com" }, { label: "existing password user" });
	await oneTap(t, t.browser(), {}, { json: { callbackURL: "https://evil.example.net" }, label: "foreign callback" });
	await oneTap(t, t.browser(), {}, { json: { nonce: undefined }, label: "no nonce" });
	await oneTap(t, t.browser(), {}, { json: { nonce: "a".repeat(32) }, label: "nonce of nobody" });
	await oneTap(t, t.browser(), { nonce: "other" }, { label: "token for another nonce" });
	const issued = t.status(await browser.request("/one-tap/nonce", { method: "POST" }), 200).body.nonce;
	const json = { idToken: await t.world.idp.idToken("google-id", { ...t.world.idp.claims, nonce: issued }, "https://accounts.google.com"), nonce: issued };
	t.status(await t.browser().request("/one-tap/callback", { json }), 200);
	t.status(await t.browser().request("/one-tap/callback", { json, label: "nonce used twice" }), 400);
});

scenario("siwe", "sign in with ethereum", async (t) => {
	t.observe("structure", await t.db.structure());
	const browser = t.browser();
	const address = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045";
	const message = (change: Partial<Record<"domain" | "address" | "uri" | "nonce" | "chainId" | "issuedAt" | "extra", string>> = {}) =>
		`${change.domain ?? "localhost:3000"} wants you to sign in with your Ethereum account:\n${change.address ?? address}\n\nSign in to Conformance\n\nURI: ${change.uri ?? "http://localhost:3000"}\nVersion: 1\nChain ID: ${change.chainId ?? "1"}\nNonce: ${change.nonce ?? "a1b2c3d4e5f6g7h8"}\nIssued At: ${change.issuedAt ?? "2026-01-01T00:00:00.000Z"}${change.extra ?? ""}`;
	const nonce = t.status(await browser.request("/siwe/nonce", { json: {} }), 200);
	t.check(nonce.body.nonce === "a1b2c3d4e5f6g7h8", "nonce");
	t.status(await browser.request("/siwe/verify", { json: { message: message(), signature: "valid" } }), 200);
	t.data(await browser.client.getSession());
	await browser.request("/siwe/verify", { json: { message: message(), signature: "valid" }, label: "nonce used twice" });
	const attempt = async (label: string, json: Record<string, unknown>) => {
		const other = t.browser();
		await other.request("/siwe/get-nonce", { json: {} });
		await other.request("/siwe/verify", { json, label });
		return other;
	};
	await attempt("same wallet", { message: message(), signature: "valid" });
	await attempt("lower case address", { message: message({ address: address.toLowerCase() }), signature: "valid" });
	await attempt("other chain", { message: message({ chainId: "137" }), signature: "valid" });
	await attempt("invalid signature", { message: message(), signature: "forged" });
	await attempt("other domain", { message: message({ domain: "evil.example.net" }), signature: "valid" });
	await attempt("other nonce", { message: message({ nonce: "zzzzzzzzzzzz" }), signature: "valid" });
	await attempt("expired", { message: message({ extra: "\nExpiration Time: 2020-01-01T00:00:00.000Z" }), signature: "valid" });
	await attempt("not yet valid", { message: message({ extra: "\nNot Before: 2099-01-01T00:00:00.000Z" }), signature: "valid" });
	await attempt("not a message", { message: "hello", signature: "valid" });
	await attempt("with email", { message: message({ address: "0x0000000000000000000000000000000000000001" }), signature: "valid", email: "wallet@example.com" });
	await attempt("bad email", { message: message(), signature: "valid", email: "bad" });
	await attempt("extra member", { message: message(), signature: "valid", walletAddress: address });
	await t.browser().request("/siwe/verify", { json: {} });
	await t.browser().request("/siwe/nonce", { method: "POST" });
});

scenario("last-login-method", "cookie names the method", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	t.observe("after sign-up", browser.cookie("better-auth.last_used_login_method"));
	t.data(await browser.client.signIn.email({ email: "ada@example.com", password }));
	t.observe("after sign-in", browser.cookie("better-auth.last_used_login_method"));
	await social(t, browser, "google");
	t.observe("after google", browser.cookie("better-auth.last_used_login_method"));
	t.data(await browser.client.signIn.magicLink({ email: "ada@example.com" }));
	await browser.open((await t.mail("magic-link")).url);
	t.observe("after magic link", browser.cookie("better-auth.last_used_login_method"));
	await browser.request("/sign-in/email", { json: { email: "ada@example.com", password: "wrong password" } });
	t.data(await browser.client.signOut());
});

scenario("last-login-method-stored", "column and custom cookie", async (t) => {
	const browser = t.browser();
	t.data(await browser.client.signUp.email({ email: "ada@example.com", password, name: "Ada", username: "ada" }));
	t.data(await browser.client.getSession());
	t.data(await browser.client.signIn.username({ username: "ada", password }));
	t.data(await browser.client.getSession());
	await browser.request("/update-user", { json: { lastLoginMethod: "forged" } });
});

const header = "x-captcha-response";
for (const provider of ["turnstile", "recaptcha", "hcaptcha", "captchafox"]) {
	scenario(`captcha-${provider}`, "protected endpoints", async (t) => {
		const browser = t.browser();
		const signIn = (label: string, headers: Record<string, string> = {}) => browser.request("/sign-in/email", { json: { email: "ada@example.com", password }, headers, label });
		await browser.request("/sign-up/email", { json: { email: "ada@example.com", password, name: "Ada" }, headers: { [header]: "valid-token" } });
		t.status(await signIn("no token"), 400);
		await signIn("empty token", { [header]: "" });
		t.status(await signIn("rejected token", { [header]: "invalid-token" }), 403);
		await signIn("low score", { [header]: "low-score" });
		await signIn("provider outage", { [header]: "outage" });
		t.status(await signIn("valid token", { [header]: "valid-token" }), 200);
		await browser.request("/request-password-reset", { json: { email: "ada@example.com" }, label: "reset without token" });
		await browser.request("/get-session");
	});
}

scenario("have-i-been-pwned", "compromised passwords", async (t) => {
	const browser = t.browser();
	const pwned = pwnedPassword;
	t.error(await browser.client.signUp.email({ email: "ada@example.com", password: pwned, name: "Ada" }), "PASSWORD_COMPROMISED");
	await t.signUp(browser);
	t.error(await browser.client.changePassword({ currentPassword: password, newPassword: pwned }), "PASSWORD_COMPROMISED");
	t.data(await browser.client.requestPasswordReset({ email: "ada@example.com" }));
	const { token } = await t.mail("reset-password");
	t.error(await browser.client.resetPassword({ token, newPassword: pwned }), "PASSWORD_COMPROMISED");
	t.data(await browser.client.resetPassword({ token, newPassword: "a new password" }));
	t.world.on("api.pwnedpasswords.com", () => ({ status: 503, text: "" }));
	await browser.request("/sign-up/email", { json: { email: "bob@example.com", password: "another password", name: "Bob" }, label: "service is down" });
});

scenario("i18n", "translated errors", async (t) => {
	const browser = t.browser();
	t.data(await browser.client.signUp.email({ email: "ada@example.com", password, name: "Ada", language: "fr", username: "ada" }));
	const fail = (label: string, headers: Record<string, string>, other = t.browser()) => other.request("/sign-in/email", { json: { email: "ada@example.com", password: "wrong password" }, headers, label });
	await fail("no language", {});
	await fail("german", { "accept-language": "de-DE,de;q=0.9,en;q=0.8" });
	await fail("by quality", { "accept-language": "en;q=0.5, fr;q=0.9" });
	await fail("unknown language", { "accept-language": "xx" });
	await fail("cookie", { cookie: "locale=de" });
	await fail("cookie before header", { cookie: "locale=de", "accept-language": "fr" });
	await browser.request("/sign-up/email", { json: { email: "bob@example.com", password, name: "Bob", username: "ada" }, headers: { "accept-language": "de" }, label: "plugin error" });
	await browser.request("/sign-up/email", { json: {}, headers: { "accept-language": "de" }, label: "validation error" });
	await browser.request("/update-user", { json: { username: "x" }, label: "session language" });
});
