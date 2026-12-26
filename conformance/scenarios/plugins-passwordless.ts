import { interop, password, scenario } from "../src/scenario.ts";
import { social } from "./core-social.ts";

// What plugins-sign-in.ts leaves out about username, anonymous, magic-link,
// email-otp and phone-number: unusual input, states that others have changed,
// and the ways around the main path.

scenario("username", "display names, null and unusual text", async (t) => {
	let n = 0;
	for (const names of [
		{ displayUsername: "Test_Username" },
		{ displayUsername: "Invalid Username" },
		{ displayUsername: "ab" },
		{ displayUsername: "" },
		{ displayUsername: null },
		{ username: null },
		{ username: null, displayUsername: "Only.Display" },
		{ username: "", displayUsername: "valid_username" },
		{ username: "with_null", displayUsername: null },
		{ username: "with_empty", displayUsername: "" },
		{ username: "Both_Given", displayUsername: "Fancy Display Name" },
		{ username: "𝒳𝒳" },
		{ username: "ÀÉÎ" },
		{ username: "a.b" },
		{ username: "line\n" },
		{ username: "x".repeat(30) },
	]) {
		const browser = t.browser();
		await browser.request("/sign-up/email", { json: { email: `user${n++}@example.com`, password, name: "X", ...names }, label: `sign-up with ${JSON.stringify(names)}` });
		await browser.client.getSession();
	}
	for (const [path, body] of [["/sign-up/email", "null"], ["/update-user", "null"], ["/update-user", '"username"'], ["/sign-in/username", "null"]] as const) {
		await t.browser().request(path, { method: "POST", body, headers: { "content-type": "application/json" }, label: `${path} with ${body}` });
	}
});

scenario("username", "a known address, taken names and removal", async (t) => {
	const ada = t.browser();
	t.data(await ada.client.signUp.email({ email: "ada@example.com", password, name: "Ada", username: "ada" }));
	await t.browser().request("/sign-up/email", { json: { email: "ada@example.com", password, name: "Ada", username: "other" }, label: "known address, free name" });
	await t.browser().request("/sign-up/email", { json: { email: "ada@example.com", password, name: "Ada", username: "ada" }, label: "both taken" });
	await t.browser().request("/update-user", { json: { username: "ada" }, label: "signed out, taken" });
	await t.browser().request("/update-user", { json: { username: "ab" }, label: "signed out, too short" });
	const bob = t.browser();
	await t.signUp(bob, "bob@example.com", "Bob");
	await bob.request("/update-user", { json: { username: "ADA" }, label: "taken in another case" });
	await bob.request("/update-user", { json: { username: "bob" }, label: "first name of a user without one" });
	t.data(await bob.client.getSession());
	await ada.request("/update-user", { json: { username: null }, label: "remove" });
	t.data(await ada.client.getSession());
	await bob.request("/update-user", { json: { username: "ada", displayUsername: null }, label: "take the free name" });
	t.data(await bob.client.getSession());
	await bob.request("/sign-in/username", { json: { username: "ada", password: "x".repeat(129) }, label: "long password" });
	await t.db.delete("account", { providerId: "credential" });
	await bob.request("/sign-in/username", { json: { username: "ada", password }, label: "no password" });
});

scenario("username-rules", "a username stays", async (t) => {
	const browser = t.browser();
	await browser.request("/sign-up/email", { json: { email: "ada@example.com", password, name: "Ada", displayUsername: "Not Valid!" }, label: "display name without a column" });
	await t.db.update("user", { emailVerified: true }, { email: "ada@example.com" });
	t.data(await browser.client.signIn.email({ email: "ada@example.com", password }));
	await browser.request("/update-user", { json: { username: "First-1" }, label: "set" });
	await browser.request("/update-user", { json: { username: "First-1" }, label: "the same" });
	await browser.request("/update-user", { json: { username: "first-1" }, label: "another case" });
	await browser.request("/update-user", { json: { displayUsername: "Not Valid!" }, label: "display name only" });
	t.data(await browser.client.getSession());
	await browser.request("/sign-in/username", { json: { username: "First-1", password, callbackURL: "/a?b=1&c=2" } });
	await t.db.update("user", { emailVerified: false }, { email: "ada@example.com" });
	await t.browser().request("/sign-in/username", { json: { username: "First-1", password: "wrong password" }, label: "wrong password, not verified" });
	await t.browser().request("/sign-in/username", { json: { username: "First-1", password }, label: "not verified" });
});

scenario("anonymous", "sign in to an existing account", async (t) => {
	const ada = t.browser();
	await t.signUp(ada);
	const browser = t.browser();
	t.data(await browser.client.signIn.anonymous());
	t.error(await browser.client.signIn.email({ email: "ada@example.com", password: "wrong password" }));
	t.check(t.data(await browser.client.getSession()).user.isAnonymous, "still anonymous");
	t.data(await browser.client.signIn.email({ email: "ada@example.com", password }));
	t.check((await t.mail("link-account")).to === "ada@example.com", "linked");
	t.data(await browser.client.getSession());
	t.check((await t.db.rows("user")).length === 1, "one user");
	t.data(await browser.client.signIn.anonymous()); // From a real account.
	t.data(await browser.client.getSession());
	await browser.request("/update-user", { json: { isAnonymous: false }, label: "claim to be real" });
	await t.browser().request("/sign-up/email", { json: { email: "eve@example.com", password, name: "Eve", isAnonymous: true }, label: "claim to be anonymous" });
	await browser.request("/sign-in/anonymous", { method: "POST", headers: { origin: "https://evil.example.net" }, label: "foreign origin" });
	await t.browser().request("/sign-in/anonymous", { method: "POST", headers: { origin: "https://evil.example.net" }, label: "foreign origin without cookies" });
});

scenario("anonymous", "social sign-in returns without the session cookie", async (t) => {
	const browser = t.browser();
	t.data(await browser.client.signIn.anonymous());
	await social(t, browser, "google", {}, (url) => {
		browser.setCookie("better-auth.session_token", undefined);
		return url;
	});
	await t.mail("link-account");
	t.data(await browser.client.getSession());
	t.check((await t.db.rows("user")).length === 1, "the anonymous user is deleted");

	// The browser cannot name an anonymous user itself.
	const victim = t.browser();
	const { user } = t.data(await victim.client.signIn.anonymous());
	const attacker = t.browser();
	await social(t, attacker, "google", { additionalData: { anonymousUserId: user.id } });
	t.check(t.data(await victim.client.getSession()) !== null, "the victim is still there");
});

scenario("anonymous", "sign in with the cookie of a session that has ended", async (t) => {
	const browser = t.browser();
	const { user } = await t.signUp(browser);
	await t.db.delete("session", { userId: user.id });
	t.data(await browser.client.signIn.email({ email: "ada@example.com", password })); // Upstream signs out at once, see known-differences.json.
	t.data(await browser.client.getSession());
});

scenario("magic-link", "callback URLs are kept as they are", async (t) => {
	const search = "sig=a%2Bb&returnTo=https%3A%2F%2Fexample.com%2Fresume%3Fstate%3Dabc%26step%3D2";
	const browser = t.browser();
	const send = async (email: string, urls: Record<string, string>) => {
		t.data(await browser.client.signIn.magicLink({ email, ...urls }));
		return (await t.mail("magic-link")).url as string;
	};
	await browser.open(await send("ada@example.com", { callbackURL: "https://app.example.com/cb", newUserCallbackURL: `https://app.example.com/welcome?${search}` }), { label: "new user" });
	await browser.open(await send("ada@example.com", { callbackURL: `https://app.example.com/cb?${search}` }), { label: "known user" });
	await browser.open(await send("bob@example.com", { callbackURL: "/cb" }), { label: "new user without a page of their own" });
	const failing = new URL(await send("ada@example.com", { callbackURL: "/cb", errorCallbackURL: `/error?${search}&error=old` }));
	failing.searchParams.set("token", "unknown");
	await browser.open(failing.href, { label: "failure" });
	failing.searchParams.delete("errorCallbackURL");
	await browser.open(failing.href, { label: "failure without a page of its own" });
	const relative = new URL(await send("carol@example.com", {}));
	relative.searchParams.delete("callbackURL");
	relative.searchParams.set("newUserCallbackURL", "/welcome");
	await browser.open(relative.href, { label: "JSON for a new user" });
	await browser.request("/sign-in/magic-link", { json: { email: "a@example.com", name: null }, label: "null name" });
	await browser.request("/sign-in/magic-link", { json: { email: "a@example.com", newUserCallbackURL: "https://evil.example.net" }, label: "foreign page for new users" });
	await browser.request("/sign-in/magic-link", { json: { email: "a@example.com" }, headers: { origin: "https://evil.example.net" }, label: "foreign origin" });
	await t.browser().request("/sign-in/magic-link", { json: { email: "a@example.com" }, headers: { origin: "https://evil.example.net" }, label: "foreign origin without cookies" });
});

scenario("magic-link", "a browser that forgets its user", async (t) => {
	const browser = t.browser();
	await browser.request("/sign-up/email", { json: { email: "ada@example.com", password, name: "Ada", rememberMe: false }, label: "temporary session" });
	t.data(await browser.client.signIn.magicLink({ email: "bob@example.com" }));
	await browser.open((await t.mail("magic-link")).url as string);
	t.data(await browser.client.getSession());
});

scenario("magic-link", "values that are no link", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	t.data(await browser.client.signIn.magicLink({ email: "ada@example.com" }));
	const { token } = await t.mail("magic-link");
	for (const value of ["no JSON", "{}", '{"email":"ada@example.com"}', '{"type":"magic-link","email":"ada@example.com","callbackURL":"/"}', '{"type":"other","email":"ada@example.com"}', '{"type":"magic-link","email":"ada@example.com","name":null}', '{"type":"magic-link","email":"bad"}']) {
		await t.db.update("verification", { value }, { identifier: `magic-link:${token}` });
		await browser.request(`/magic-link/verify?token=${token}`, { label: `value ${value}` });
		t.check((await t.db.rows("verification")).length === 1, "the value stays");
	}
});

scenario("email-otp", "takes over an unverified account", async (t) => {
	const attacker = t.browser();
	await t.signUp(attacker);
	const browser = t.browser();
	t.data(await browser.client.emailOtp.sendVerificationOtp({ email: "ada@example.com", type: "sign-in" }));
	t.data(await browser.client.signIn.emailOtp({ email: "ada@example.com", otp: (await t.mail("otp")).otp, name: "Ignored" }));
	t.data(await browser.client.getSession());
	t.check(t.data(await attacker.client.getSession()) === null, "the old session has ended");
	t.data(await browser.client.listAccounts());
	await t.browser().request("/sign-in/email", { json: { email: "ada@example.com", password } });
});

scenario("email-otp", "purposes do not mix and leftover codes do not sign in", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const send = async (type: string) => {
		t.data(await browser.client.emailOtp.sendVerificationOtp({ email: "ada@example.com", type }));
		return (await t.mail("otp")).otp as string;
	};
	const [verify, reset, signIn] = [await send("email-verification"), await send("forget-password"), await send("sign-in")];
	const other = t.browser();
	await other.request("/sign-in/email-otp", { json: { email: "ada@example.com", otp: verify }, label: "sign in with the code to verify" });
	await other.request("/email-otp/verify-email", { json: { email: "ada@example.com", otp: reset }, label: "verify with the code to reset" });
	await other.request("/email-otp/check-verification-otp", { json: { email: "Ada@Example.com", type: "forget-password", otp: reset }, label: "check" });
	await other.request("/sign-in/email-otp", { json: { email: "ada@example.com", otp: signIn }, label: "sign in" });
	await t.browser().request("/email-otp/verify-email", { json: { email: "ada@example.com", otp: verify }, label: "already verified" });
	await other.request("/email-otp/reset-password", { json: { email: "ADA@example.com", otp: reset, password: "x".repeat(129) }, label: "long password" });
	await other.request("/email-otp/reset-password", { json: { email: "ADA@example.com", otp: reset, password: "a new password" }, label: "reset" });
	await other.request("/email-otp/reset-password", { json: { email: "ada@example.com", otp: reset, password: "a new password" }, label: "reset again" });
	for (const [path, json] of [
		["/email-otp/verify-email", { email: "bad", otp: "123456" }],
		["/email-otp/check-verification-otp", { email: "bad", type: "sign-in", otp: "123456" }],
		["/sign-in/email-otp", { email: "bad", otp: "123456" }],
		["/email-otp/reset-password", { email: "bad", otp: "123456", password }],
		["/email-otp/request-password-reset", { email: "bad" }],
		["/forget-password/email-otp", { email: "bad" }],
		["/email-otp/request-email-change", { newEmail: "bad" }],
		["/email-otp/change-email", { newEmail: "bad", otp: "123456" }],
	] as const) await browser.request(path, { json, label: `${path} with a bad address` });
	await browser.request("/email-otp/send-verification-otp", { json: { email: "a@example.com", type: "sign-in" }, headers: { origin: "https://evil.example.net" }, label: "foreign origin" });
	await t.browser().request("/email-otp/send-verification-otp", { json: { email: "a@example.com", type: "sign-in" }, headers: { origin: "https://evil.example.net" }, label: "foreign origin without cookies" });
});

scenario("email-otp", "sign up with members that have no column", async (t) => {
	const browser = t.browser();
	t.data(await browser.client.emailOtp.sendVerificationOtp({ email: "ada@example.com", type: "sign-in" }));
	await browser.request("/sign-in/email-otp", { json: { email: "ada@example.com", otp: (await t.mail("otp")).otp, emailVerified: false, id: "mine", createdAt: "x", unknown: [1] } });
	t.data(await browser.client.getSession());
	await t.call("createVerificationOTP", { body: { email: "bad", type: "change-email" } });
	await t.call("createVerificationOTP", { body: { email: "a@example.com", type: "other" } });
	await t.call("getVerificationOTP", { query: { email: "bad", type: "change-email" } });
	await t.call("getVerificationOTP", { query: {} });
});

scenario("email-otp-strict", "codes instead of links", async (t) => {
	const browser = t.browser();
	t.data(await browser.client.signUp.email({ email: "ada@example.com", password, name: "Ada" }));
	await t.mail("otp");
	t.check((await t.outbox()).length === 1, "one code, no link");
	await browser.request("/sign-up/email", { json: { email: "ada@example.com", password, name: "Ada" }, label: "known address" });
	await browser.request("/sign-in/email", { json: { email: "ada@example.com", password }, label: "not verified" });
	await browser.request("/send-verification-email", { json: { email: "ada@example.com" } });
	const { otp } = await t.mail("otp");
	await browser.request("/email-otp/verify-email", { json: { email: "ada@example.com", otp } });
	t.data(await browser.client.getSession());
	t.data(await browser.client.emailOtp.sendVerificationOtp({ email: "ada@example.com", type: "sign-in" }));
	await t.mail("otp");
	await t.call("getVerificationOTP", { query: { email: "ada@example.com", type: "sign-in" } });
	await t.advance("61s");
	await browser.request("/sign-in/email-otp", { json: { email: "ada@example.com", otp: "00000000" }, label: "expired" });
	await browser.request("/email-otp/request-email-change", { json: { newEmail: "byron@example.com", otp: "00000000" }, label: "no code for the current address" });
});

scenario("email-otp-encrypted", "attempts and expiry of a code that is sent again", async (t) => {
	const browser = t.browser();
	const send = async () => {
		t.data(await browser.client.emailOtp.sendVerificationOtp({ email: "ada@example.com", type: "sign-in" }));
		return (await t.mail("otp")).otp as string;
	};
	const guess = (label: string) => browser.request("/sign-in/email-otp", { json: { email: "ada@example.com", otp: "wrong" }, label });
	const first = await send();
	await guess("first");
	await guess("second");
	t.check((await send()) === first, "the same code");
	await guess("third");
	const next = await send();
	t.check(next !== first, "a new code after three wrong guesses");
	await t.advance("4m");
	t.check((await send()) === next, "the same code, with a longer life");
	await t.advance("4m");
	await t.call("getVerificationOTP", { query: { email: "ada@example.com", type: "sign-in" } });
	await t.advance("2m");
	t.check((await send()) !== next, "a new code after it has expired");
});

scenario("phone-number", "remove, reclaim and take a number", async (t) => {
	const phoneNumber = "+491701234567";
	const code = async (browser = t.browser()) => {
		t.data(await browser.client.phoneNumber.sendOtp({ phoneNumber }));
		return (await t.mail("phone-otp")).otp as string;
	};
	const first = t.browser();
	await first.request("/phone-number/verify", { json: { phoneNumber, code: await code(), name: "Ignored", phoneNumberVerified: false, email: "mine@example.com" }, label: "sign up" });
	const second = t.browser();
	await t.signUp(second);
	await second.request("/phone-number/verify", { json: { phoneNumber, code: await code(), updatePhoneNumber: true }, label: "taken" });
	await t.browser().request("/phone-number/verify", { json: { phoneNumber, code: await code(), updatePhoneNumber: true }, label: "signed out" });
	await first.request("/update-user", { json: { phoneNumber: null }, label: "remove" });
	t.data(await first.client.getSession());
	await second.request("/phone-number/verify", { json: { phoneNumber, code: await code(), updatePhoneNumber: true }, label: "claim" });
	t.data(await second.client.getSession());
	await second.request("/update-user", { json: { phoneNumber: "" }, label: "empty" });
	await second.request("/update-user", { json: { phoneNumberVerified: true }, label: "claim to be verified" });
	await t.browser().request("/phone-number/verify", { json: { phoneNumber: "+491700000009", code: "1", phoneNumberVerified: true }, label: "no code" });
	const third = t.browser();
	await third.request("/sign-up/email", { json: { email: "carol@example.com", password, name: "Carol", phoneNumber: "" }, label: "sign up with an empty number" });
	t.data(await third.client.getSession());
	await t.browser().request("/sign-in/phone-number", { json: { phoneNumber, password: "x".repeat(129) }, label: "long password" });
	await t.browser().request("/sign-in/phone-number", { json: { phoneNumber, password, rememberMe: false }, label: "for this browser session" });
	await t.db.update("account", { password: null }, { providerId: "credential" });
	await t.browser().request("/sign-in/phone-number", { json: { phoneNumber, password }, label: "account without a password" });
	await t.db.delete("account", { providerId: "credential" });
	await t.browser().request("/sign-in/phone-number", { json: { phoneNumber, password }, label: "no password account" });
});

scenario("phone-number", "attempts to reset a password", async (t) => {
	const phoneNumber = "+491701234567";
	const browser = t.browser();
	t.data(await browser.client.phoneNumber.sendOtp({ phoneNumber }));
	t.data(await browser.client.phoneNumber.verify({ phoneNumber, code: (await t.mail("phone-otp")).otp }));
	const reset = (label: string, otp: string) => browser.request("/phone-number/reset-password", { json: { phoneNumber, otp, newPassword: "a new password" }, label });
	await reset("no code", "123456");
	t.data(await browser.client.phoneNumber.requestPasswordReset({ phoneNumber }));
	const { otp } = await t.mail("phone-reset-otp");
	for (let i = 0; i < 4; i++) await reset(`wrong ${i}`, "wrong");
	await reset("right, too late", otp);
	t.data(await browser.client.phoneNumber.requestPasswordReset({ phoneNumber }));
	const second = await t.mail("phone-reset-otp");
	await t.advance("6m");
	await reset("expired", second.otp);
	t.data(await browser.client.phoneNumber.requestPasswordReset({ phoneNumber }));
	const third = await t.mail("phone-reset-otp");
	await reset("right", third.otp);
	await reset("used", third.otp);
});

scenario("phone-number-strict", "a number that is not verified proves nothing", async (t) => {
	const phoneNumber = "+491701234567";
	const browser = t.browser();
	await t.signUp(browser);
	await t.db.update("user", { phoneNumber }, { email: "ada@example.com" });
	await browser.request("/phone-number/request-password-reset", { json: { phoneNumber } });
	const row = (await t.db.rows("verification"))[0];
	await browser.request("/phone-number/reset-password", { json: { phoneNumber, otp: String(row!.value).split(":")[0], newPassword: "a new password" }, label: "reset" });
	await browser.request("/sign-in/phone-number", { json: { phoneNumber, password: "wrong password" }, label: "wrong password" });
	await browser.request("/phone-number/verify", { json: { phoneNumber: "+491709999999", code: "0000" }, label: "no code" });
	t.data(await browser.client.phoneNumber.sendOtp({ phoneNumber: "+491709999999" }));
	const { otp } = await t.mail("phone-otp", (m) => m.to === "+491709999999");
	await browser.request("/phone-number/verify", { json: { phoneNumber: "+491709999999", code: otp }, label: "nobody has the number" });
});

interop("magic-link-strict", "a link of one server opens the other", async (t) => {
	await t.signUp(t.first.browser());
	t.data(await t.first.browser().client.signIn.magicLink({ email: "ada@example.com", callbackURL: "/dashboard" }));
	const { url } = await t.mail("magic-link");
	const browser = t.second.browser();
	t.check((await browser.open(url)).location?.endsWith("/dashboard"), "signed in");
	t.check(t.data(await browser.client.getSession()).user.emailVerified, "verified");
	t.check((await t.first.browser().open(url)).location?.includes("error=INVALID_TOKEN"), "used");
});

interop("email-otp-encrypted", "codes and attempts are shared", async (t) => {
	const send = async (browser = t.first.browser()) => {
		t.data(await browser.client.emailOtp.sendVerificationOtp({ email: "ada@example.com", type: "sign-in" }));
		return (await t.mail("otp")).otp as string;
	};
	const otp = await send();
	t.error(await t.second.browser().client.signIn.emailOtp({ email: "ada@example.com", otp: "000000x" }), "INVALID_OTP");
	t.error(await t.first.browser().client.signIn.emailOtp({ email: "ada@example.com", otp: "000000x" }), "INVALID_OTP");
	t.check((await send(t.second.browser())) === otp, "the other server sends the same code");
	const browser = t.second.browser();
	t.data(await browser.client.signIn.emailOtp({ email: "ada@example.com", otp, name: "Ada" }));
	t.check(t.data(await t.first.browser().client.getSession()) === null, "nothing leaks");
	await send();
	for (let i = 0; i < 3; i++) t.error(await (i % 2 ? t.first : t.second).browser().client.signIn.emailOtp({ email: "ada@example.com", otp: "000000x" }), "INVALID_OTP");
	t.error(await t.first.browser().client.signIn.emailOtp({ email: "ada@example.com", otp: "000000x" }), "TOO_MANY_ATTEMPTS");
});

interop("email-otp-strict", "hashed codes", async (t) => {
	t.data(await t.first.browser().client.signUp.email({ email: "ada@example.com", password, name: "Ada" }));
	const { otp } = await t.mail("otp");
	const browser = t.second.browser();
	t.data(await browser.client.emailOtp.verifyEmail({ email: "ada@example.com", otp }));
	t.check(t.data(await browser.client.getSession()).user.emailVerified, "verified");
});

interop("phone-number", "codes and passwords", async (t) => {
	const phoneNumber = "+491701234567";
	t.data(await t.first.browser().client.phoneNumber.sendOtp({ phoneNumber }));
	const { otp } = await t.mail("phone-otp");
	t.error(await t.second.browser().client.phoneNumber.verify({ phoneNumber, code: "wrong" }), "INVALID_OTP");
	t.data(await t.first.browser().client.phoneNumber.verify({ phoneNumber, code: otp }));
	t.data(await t.first.browser().client.phoneNumber.requestPasswordReset({ phoneNumber }));
	const reset = await t.mail("phone-reset-otp");
	t.data(await t.second.browser().client.phoneNumber.resetPassword({ phoneNumber, otp: reset.otp, newPassword: "a new password" }));
	t.data(await t.first.browser().client.signIn.phoneNumber({ phoneNumber, password: "a new password" }));
});

interop("username", "names and passwords", async (t) => {
	t.data(await t.first.browser().client.signUp.email({ email: "ada@example.com", password, name: "Ada", username: "Ada_L" }));
	const browser = t.second.browser();
	t.data(await browser.client.signIn.username({ username: "ADA_l", password }));
	t.data(await browser.client.updateUser({ username: "Countess" }));
	t.check(t.data(await t.first.browser().client.isUsernameAvailable({ username: "countess" })).available === false, "taken");
	t.data(await t.first.browser().client.signIn.username({ username: "countess", password }));
});

interop("anonymous", "an anonymous user of the other server", async (t) => {
	const a = t.first.browser();
	t.data(await a.client.signIn.anonymous());
	const b = t.second.take(a);
	t.data(await b.client.signUp.email({ email: "ada@example.com", password, name: "Ada" }));
	await t.mail("link-account");
	t.check((await t.db.rows("user")).length === 1, "the anonymous user is deleted");
});
