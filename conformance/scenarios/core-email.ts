import { SignJWT } from "jose";
import { password, scenario } from "../src/scenario.ts";

scenario("basic", "sign up, get session, sign out, sign in", async (t) => {
	const browser = t.browser();
	const { user, token } = await t.signUp(browser, "Ada@Example.COM");
	t.check(user.email === "ada@example.com", "the email is stored in lower case");
	const session = t.data(await browser.client.getSession());
	t.check(session.session.token === token, "sign-up signs in");
	t.data(await browser.client.signOut());
	t.check(t.data(await browser.client.getSession()) === null, "signed out");
	t.data(await browser.client.signIn.email({ email: "ADA@example.com", password }));
	t.check(t.data(await browser.client.getSession()).user.id === user.id, "the same user");
});

scenario("basic", "sign up with every field", async (t) => {
	const browser = t.browser();
	t.data(await browser.client.signUp.email({ email: "grace@example.com", password, name: "Grace Hopper", image: "https://app.example.com/grace.png", callbackURL: "/welcome", rememberMe: false }));
	t.data(await browser.client.getSession());
});

scenario("basic", "sign up twice", async (t) => {
	await t.signUp(t.browser());
	const other = t.browser();
	t.error(await other.client.signUp.email({ email: "ADA@example.com", password: "another password", name: "Imposter" }), "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL", 422);
	t.check(t.data(await other.client.getSession()) === null, "no session for the second one");
});

scenario("basic", "sign up validation", async (t) => {
	const browser = t.browser();
	const valid = { email: "ada@example.com", password, name: "Ada" };
	for (const json of [
		{},
		{ ...valid, email: undefined },
		{ ...valid, email: "not-an-email" },
		{ ...valid, email: "" },
		{ ...valid, email: 5 },
		{ ...valid, email: null },
		{ ...valid, email: "ada@localhost" },
		{ ...valid, email: "ada..b@example.com" },
		{ ...valid, email: " ada@example.com" },
		{ ...valid, name: undefined },
		{ ...valid, name: 7 },
		{ ...valid, password: undefined },
		{ ...valid, password: "" },
		{ ...valid, password: "short" },
		{ ...valid, password: "x".repeat(129) },
		{ ...valid, password: ["array"] },
		{ ...valid, rememberMe: "yes" },
		{ ...valid, image: 5 },
		{ ...valid, callbackURL: 5 },
		{ email: 1, password: 2, name: 3 },
		[],
		"text",
		null,
	]) {
		const reply = await browser.request("/sign-up/email", { json });
		t.check(reply.status >= 400, `${JSON.stringify(json)} is rejected`);
	}
});

scenario("basic", "sign up ignores fields the schema does not have", async (t) => {
	const browser = t.browser();
	await browser.request("/sign-up/email", { json: { email: "ada@example.com", password, name: "Ada", role: "admin", emailVerified: true, id: "chosen", createdAt: "2001-01-01T00:00:00.000Z" } });
	await browser.request("/sign-up/email", { json: { email: "bob@example.com", password, name: "Bob", emailVerified: false } });
	await browser.request("/sign-up/email", { json: { email: "eve@example.com", password, name: "Eve", unknown: { nested: true } } });
	await browser.request("/get-session");
});

scenario("basic", "unicode and length limits", async (t) => {
	const browser = t.browser();
	t.data(await browser.client.signUp.email({ email: "zoe2@example.com", password: "pässwörd-🔐-日本語", name: "Zoë 日本 <script>&amp;" }));
	t.data(await browser.client.signIn.email({ email: "zoe2@example.com", password: "pässwörd-🔐-日本語" }));
	// The same password in another normalization form.
	await browser.client.signIn.email({ email: "zoe2@example.com", password: "pässwörd-🔐-日本語".normalize("NFD") });
	t.data(await browser.client.signUp.email({ email: "long@example.com", password: "x".repeat(128), name: "n".repeat(1000) }));
	// The limits count UTF-16 units.
	await browser.request("/sign-up/email", { json: { email: "emoji@example.com", password: "🔐🔐🔐🔐", name: "Emoji" } });
	await browser.request("/sign-up/email", { json: { email: "emoji2@example.com", password: "🔐🔐🔐", name: "Emoji" } });
});

scenario("basic", "sign in with wrong credentials", async (t) => {
	await t.signUp(t.browser());
	const browser = t.browser();
	t.error(await browser.client.signIn.email({ email: "ada@example.com", password: "wrong password" }), "INVALID_EMAIL_OR_PASSWORD", 401);
	t.error(await browser.client.signIn.email({ email: "nobody@example.com", password }), "INVALID_EMAIL_OR_PASSWORD", 401);
	for (const json of [{}, { email: "ada@example.com" }, { password }, { email: "bad", password }, { email: "ada@example.com", password: "" }, { email: "ada@example.com", password: "x".repeat(200) }, { email: 1, password: 2 }, { email: "ada@example.com", password, rememberMe: "no" }]) {
		t.check((await browser.request("/sign-in/email", { json })).status >= 400, "rejected");
	}
});

scenario("basic", "sign in without a credential account", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	await t.db.delete("account", { providerId: "credential" });
	t.error(await browser.client.signIn.email({ email: "ada@example.com", password }), "INVALID_EMAIL_OR_PASSWORD");
	t.error(await browser.client.changePassword({ currentPassword: password, newPassword: "a new password" }), "CREDENTIAL_ACCOUNT_NOT_FOUND");
	await t.call("setPassword", { body: { newPassword: "set by the server" }, headers: { cookie: `better-auth.session_token=${browser.cookie("better-auth.session_token")}` } });
	t.data(await browser.client.signIn.email({ email: "ada@example.com", password: "set by the server" }));
	await t.call("setPassword", { body: { newPassword: "a second time" }, headers: { cookie: `better-auth.session_token=${browser.cookie("better-auth.session_token")}` } });
});

scenario("basic", "sign in with callback", async (t) => {
	await t.signUp(t.browser());
	const browser = t.browser();
	const reply = t.status(await browser.request("/sign-in/email", { json: { email: "ada@example.com", password, callbackURL: "/dashboard" } }), 200);
	t.check(reply.body.redirect === true, "asks the client to redirect");
	await browser.request("/sign-in/email", { json: { email: "ada@example.com", password, callbackURL: "https://app.example.com/dashboard" } });
	t.status(await browser.request("/sign-in/email", { json: { email: "ada@example.com", password, callbackURL: "https://evil.example.net/" } }), 403);
	t.status(await t.browser().request("/sign-in/email", { json: { email: "ada@example.com", password, callbackURL: "//evil.example.net/" } }), 403);
});

scenario("basic", "remember me", async (t) => {
	await t.signUp(t.browser());
	const browser = t.browser();
	t.data(await browser.client.signIn.email({ email: "ada@example.com", password, rememberMe: false }));
	t.check(browser.cookie("better-auth.dont_remember"), "a marker cookie is set");
	t.data(await browser.client.getSession());
	t.data(await browser.client.updateUser({ name: "Ada Byron" }));
	t.data(await browser.client.signIn.email({ email: "ada@example.com", password, rememberMe: true }));
	t.data(await browser.client.getSession());
	t.data(await browser.client.signOut());
});

scenario("basic", "form posts", async (t) => {
	const browser = t.browser();
	t.status(await browser.request("/sign-up/email", { form: { email: "ada@example.com", password, name: "Ada" } }), 200);
	const other = t.browser();
	t.status(await other.request("/sign-in/email", { form: { email: "ada@example.com", password } }), 200);
	await other.request("/sign-in/email", { form: { email: "ada@example.com", password, callbackURL: "/dashboard" } });
	await other.request("/sign-in/email", { form: { email: "ada@example.com" } });
	// A cross-site form must not sign anybody in.
	const victim = t.browser();
	const headers = { origin: "https://evil.example.net", "sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document" };
	t.status(await victim.request("/sign-in/email", { form: { email: "ada@example.com", password }, headers }), 403);
	t.status(await victim.request("/sign-up/email", { form: { email: "eve@example.com", password, name: "Eve" }, headers }), 403);
	await victim.request("/sign-in/email", { form: { email: "ada@example.com", password }, headers: { "sec-fetch-site": "same-site", "sec-fetch-mode": "navigate", origin: "https://app.example.com" } });
});

scenario("basic", "sign out", async (t) => {
	const browser = t.browser();
	t.data(await browser.client.signOut());
	await t.signUp(browser);
	const copy = browser.clone();
	t.data(await browser.client.signOut());
	t.check(t.data(await copy.client.getSession()) === null, "the session is gone for everyone");
	await copy.request("/sign-out", { method: "POST" });
	await copy.request("/sign-out", { json: { callbackURL: "/bye", state: "s", disableRedirect: true } });
	await copy.request("/sign-out", { json: { callbackURL: 5 } });
});

scenario("basic", "password reset", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	t.data(await browser.client.requestPasswordReset({ email: "ADA@example.com", redirectTo: "https://app.example.com/reset?step=2" }));
	const mail = await t.mail("reset-password");
	const link = await browser.open(mail.url);
	t.status(link, 302);
	const token = new URL(link.location!).searchParams.get("token")!;
	t.check(token === mail.token, "the link leads to the page with the token");
	t.error(await browser.client.resetPassword({ newPassword: "short", token }), "PASSWORD_TOO_SHORT");
	t.error(await browser.client.resetPassword({ newPassword: "x".repeat(129), token }), "PASSWORD_TOO_LONG");
	t.data(await browser.client.resetPassword({ newPassword: "a new password", token }));
	t.error(await browser.client.resetPassword({ newPassword: "once more please", token }), "INVALID_TOKEN");
	const other = t.browser();
	t.error(await other.client.signIn.email({ email: "ada@example.com", password }));
	t.data(await other.client.signIn.email({ email: "ada@example.com", password: "a new password" }));
	t.check(t.data(await browser.client.getSession()) !== null, "existing sessions survive by default");
	await browser.open(mail.url);
});

scenario("basic", "password reset errors", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	t.data(await browser.client.requestPasswordReset({ email: "nobody@example.com" }));
	t.data(await browser.client.requestPasswordReset({ email: "ada@example.com" }));
	const mail = await t.mail("reset-password");
	await browser.open(mail.url);
	await browser.request("/request-password-reset", { json: { email: "bad" } });
	await browser.request("/request-password-reset", { json: {} });
	await browser.request("/request-password-reset", { json: { email: "ada@example.com", redirectTo: "https://evil.example.net" } });
	await browser.request("/reset-password", { json: { newPassword: "a new password" } });
	await browser.request("/reset-password", { json: { token: "unknown", newPassword: "a new password" } });
	await browser.request("/reset-password", { json: { token: mail.token } });
	await browser.open(`/reset-password/unknown?callbackURL=${encodeURIComponent("/reset")}`);
	await browser.open("/reset-password/unknown?callbackURL=https%3A%2F%2Fevil.example.net");
	await browser.open(`/reset-password/${mail.token}?callbackURL=myapp%3A%2F%2Freset`);
	await t.db.update("verification", { expiresAt: new Date(t.now() - 1000) }, { value: (await t.db.row("user")).id });
	await browser.open(`/reset-password/${mail.token}?callbackURL=${encodeURIComponent("/reset")}`);
	t.error(await browser.client.resetPassword({ newPassword: "a new password", token: mail.token }), "INVALID_TOKEN");
	// The token may also come in the query.
	t.data(await browser.client.requestPasswordReset({ email: "ada@example.com", redirectTo: "/reset" }));
	const second = await t.mail("reset-password");
	t.status(await browser.request(`/reset-password?token=${second.token}`, { json: { newPassword: "a new password" } }), 200);
});

scenario("basic", "password reset creates a credential account", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	await t.db.delete("account", { providerId: "credential" });
	t.data(await browser.client.requestPasswordReset({ email: "ada@example.com" }));
	const mail = await t.mail("reset-password");
	t.data(await browser.client.resetPassword({ newPassword: "a new password", token: mail.token }));
	t.data(await t.browser().client.signIn.email({ email: "ada@example.com", password: "a new password" }));
});

scenario("basic", "email verification", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	t.data(await browser.client.sendVerificationEmail({ email: "ada@example.com", callbackURL: "/verified" }));
	const mail = await t.mail("verification-email");
	t.status(await t.browser().open(mail.url), 302);
	t.check(t.data(await browser.client.getSession()).user.emailVerified === true, "verified");
	await browser.open(mail.url);
	t.error(await browser.client.sendVerificationEmail({ email: "ada@example.com" }), "EMAIL_ALREADY_VERIFIED");
	t.error(await browser.client.sendVerificationEmail({ email: "other@example.com" }), "EMAIL_MISMATCH");
	// Without a session the answer reveals nothing.
	t.data(await t.browser().client.sendVerificationEmail({ email: "nobody@example.com" }));
	t.data(await t.browser().client.sendVerificationEmail({ email: "ada@example.com" }));
});

scenario("basic", "email verification errors", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	t.data(await browser.client.sendVerificationEmail({ email: "ada@example.com" }));
	const { token } = await t.mail("verification-email");
	await browser.open("/verify-email");
	await browser.open("/verify-email?token=garbage");
	await browser.open("/verify-email?token=garbage&callbackURL=/done");
	await browser.open("/verify-email?token=garbage&callbackURL=%2Fdone%3Fa%3Db");
	await browser.open(`/verify-email?token=${token.slice(0, -3)}abc`);
	await browser.open(`/verify-email?token=${token}&callbackURL=https%3A%2F%2Fevil.example.net`);
	await browser.request("/send-verification-email", { json: { email: "bad" } });
	await browser.request("/send-verification-email", { json: {} });
	t.status(await browser.request(`/verify-email?token=${token}`), 200);
	await t.db.delete("user", { email: "ada@example.com" });
	await t.browser().open(`/verify-email?token=${token}&callbackURL=%2Fdone`);
	await t.browser().request(`/verify-email?token=${token}`);
});

scenario("basic", "expired verification link", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	t.data(await browser.client.sendVerificationEmail({ email: "ada@example.com" }));
	const { url, token } = await t.mail("verification-email");
	await t.advance("61m");
	const reply = t.status(await browser.open(url), 302);
	t.check(reply.location!.includes("TOKEN_EXPIRED"), "the error is in the URL");
	t.status(await browser.request(`/verify-email?token=${token}`), 401);
});

scenario("email-verification", "schema", async (t) => {
	t.observe("structure", await t.db.structure());
});

scenario("email-verification", "sign up needs verification", async (t) => {
	const browser = t.browser();
	const result = t.data(await browser.client.signUp.email({ email: "ada@example.com", password, name: "Ada", callbackURL: "https://app.example.com/welcome?from=mail" }));
	t.check(result.token === null, "no session before verification");
	t.check(t.data(await browser.client.getSession()) === null, "no session");
	t.error(await browser.client.signIn.email({ email: "ada@example.com", password, callbackURL: "/again" }), "EMAIL_NOT_VERIFIED", 403);
	t.error(await browser.client.signIn.email({ email: "ada@example.com", password: "wrong password" }), "INVALID_EMAIL_OR_PASSWORD", 401);
	const first = await t.mail("verification-email");
	const again = await t.mail("verification-email");
	t.check(again.url.includes("again"), "sign-in sends another link");
	const reply = t.status(await browser.open(first.url), 302);
	t.check(reply.location === "https://app.example.com/welcome?from=mail", "back to the application");
	t.check(t.data(await browser.client.getSession()).user.emailVerified, "signed in by the link");
	await browser.open(again.url);
	t.data(await t.browser().client.signIn.email({ email: "ada@example.com", password }));
});

scenario("email-verification", "sign up does not reveal existing users", async (t) => {
	const browser = t.browser();
	const first = t.data(await browser.client.signUp.email({ email: "ada@example.com", password, name: "Ada" }));
	const second = t.data(await browser.client.signUp.email({ email: "ada@example.com", password: "another password", name: "Imposter", image: "https://app.example.com/x.png" }));
	t.check(second.token === null && second.user.id !== first.user.id, "looks like a new user");
	await t.mail("existing-user-sign-up");
	t.check((await t.db.rows("user")).length === 1, "but is none");
	await browser.request("/sign-up/email", { json: { email: "ada@example.com", password: "short", name: "Imposter" } });
});

scenario("email-verification", "password reset revokes sessions", async (t) => {
	const browser = t.browser();
	t.data(await browser.client.signUp.email({ email: "ada@example.com", password, name: "Ada" }));
	await browser.open((await t.mail("verification-email")).url);
	t.data(await browser.client.requestPasswordReset({ email: "ada@example.com", redirectTo: "/reset" }));
	const mail = await t.mail("reset-password");
	t.data(await t.browser().client.resetPassword({ newPassword: "a new password", token: mail.token }));
	await t.mail("password-was-reset");
	t.check(t.data(await browser.client.getSession()) === null, "the session is revoked");
});

scenario("email-verification", "change email with confirmation", async (t) => {
	const browser = t.browser();
	t.data(await browser.client.signUp.email({ email: "ada@example.com", password, name: "Ada" }));
	await browser.open((await t.mail("verification-email")).url);
	t.data(await browser.client.changeEmail({ newEmail: "Byron@Example.com", callbackURL: "/settings" }));
	const confirmation = await t.mail("change-email-confirmation");
	t.status(await browser.open(confirmation.url), 302);
	const verification = await t.mail("verification-email");
	t.check(verification.to === "byron@example.com", "goes to the new address");
	t.check(t.data(await browser.client.getSession()).user.email === "ada@example.com", "unchanged until verified");
	t.status(await browser.open(verification.url), 302);
	t.check(t.data(await browser.client.getSession()).user.email === "byron@example.com", "changed");
	await browser.open(confirmation.url);
	await browser.open(verification.url);
	t.data(await t.browser().client.signIn.email({ email: "byron@example.com", password }));
});

scenario("email-verification", "delete account by mail", async (t) => {
	const browser = t.browser();
	t.data(await browser.client.signUp.email({ email: "ada@example.com", password, name: "Ada" }));
	await browser.open((await t.mail("verification-email")).url);
	t.data(await browser.client.deleteUser({ callbackURL: "/goodbye" }));
	const mail = await t.mail("delete-account");
	t.status(await t.browser().open(mail.url), 404);
	await browser.request("/delete-user/callback?token=wrong");
	await browser.request("/delete-user/callback?token=wrong&callbackURL=https%3A%2F%2Fevil.example.net");
	t.error(await browser.client.deleteUser({ token: "wrong" }));
	t.status(await browser.open(mail.url), 302);
	t.check((await t.db.rows("user")).length === 0, "the user is gone");
	t.check(t.data(await browser.client.getSession()) === null, "signed out");
	await browser.open(mail.url);
});

scenario("email-verification", "delete account with token in the body", async (t) => {
	const browser = t.browser();
	t.data(await browser.client.signUp.email({ email: "ada@example.com", password, name: "Ada" }));
	await browser.open((await t.mail("verification-email")).url);
	t.data(await browser.client.deleteUser({ password }));
	const mail = await t.mail("delete-account");
	t.data(await browser.client.deleteUser({ token: mail.token }));
	t.check((await t.db.rows("user")).length === 0, "the user is gone");
});

scenario("email-verification", "expired tokens", async (t) => {
	const browser = t.browser();
	t.data(await browser.client.signUp.email({ email: "ada@example.com", password, name: "Ada" }));
	const verification = await t.mail("verification-email");
	await t.advance("11m");
	await browser.open(verification.url);
	t.error(await browser.client.signIn.email({ email: "ada@example.com", password }));
	await browser.open((await t.mail("verification-email")).url);
	t.data(await browser.client.requestPasswordReset({ email: "ada@example.com" }));
	const reset = await t.mail("reset-password");
	t.data(await browser.client.deleteUser({}));
	const removal = await t.mail("delete-account");
	await t.advance("11m");
	t.error(await browser.client.resetPassword({ newPassword: "a new password", token: reset.token }), "INVALID_TOKEN");
	t.status(await browser.open(removal.url), 404);
});

scenario("password-rules", "no automatic sign-in", async (t) => {
	const browser = t.browser();
	const { token } = t.data(await browser.client.signUp.email({ email: "ada@example.com", password, name: "Ada" }));
	t.check(token === null, "no session");
	t.data(await browser.client.signUp.email({ email: "ada@example.com", password, name: "Ada" }));
	t.error(await browser.client.signUp.email({ email: "bob@example.com", password: "123456789", name: "Bob" }), "PASSWORD_TOO_SHORT");
	t.error(await browser.client.signUp.email({ email: "bob@example.com", password: "x".repeat(21), name: "Bob" }), "PASSWORD_TOO_LONG");
	t.data(await browser.client.signIn.email({ email: "ada@example.com", password }));
	t.error(await browser.client.changePassword({ currentPassword: password, newPassword: "123456789" }), "PASSWORD_TOO_SHORT");
	t.error(await browser.client.changePassword({ currentPassword: password, newPassword: "x".repeat(21) }), "PASSWORD_TOO_LONG");
	// Features that are off by default.
	t.error(await browser.client.changeEmail({ newEmail: "new@example.com" }));
	t.error(await browser.client.deleteUser({}));
	await browser.request("/delete-user/callback?token=x");
	t.error(await browser.client.requestPasswordReset({ email: "ada@example.com" }), "RESET_PASSWORD_DISABLED");
	t.error(await browser.client.sendVerificationEmail({ email: "ada@example.com" }), "VERIFICATION_EMAIL_NOT_ENABLED");
});

scenario("no-password", "email and password are off", async (t) => {
	const browser = t.browser();
	t.error(await browser.client.signUp.email({ email: "ada@example.com", password, name: "Ada" }), "EMAIL_PASSWORD_SIGN_UP_DISABLED");
	t.error(await browser.client.signIn.email({ email: "ada@example.com", password }));
	t.error(await browser.client.requestPasswordReset({ email: "ada@example.com" }));
	await browser.request("/sign-in/social", { json: { provider: "google" } });
});

scenario("restricted", "sign-up, linking and paths are off", async (t) => {
	const browser = t.browser();
	t.error(await browser.client.signUp.email({ email: "ada@example.com", password, name: "Ada" }), "EMAIL_PASSWORD_SIGN_UP_DISABLED");
	t.status(await browser.request("/ok"), 404);
	t.status(await browser.request("/ok/"), 404);
	t.status(await browser.request("/list-sessions"), 404);
	t.status(await browser.request("/list-sessions?x=1"), 404);
	await browser.request("//list-sessions");
	await browser.request("/list-sessions/");
	await browser.request("/sign-in/email", { json: { email: "ada@example.com", password, callbackURL: "https://app.example.com" } });
});

scenario("email-at-once", "sign up twice with a synthetic user of the application", async (t) => {
	const browser = t.browser();
	const body = { email: "ada@example.com", password, name: "Ada", invitedBy: "bob", note: "internal" };
	const first = t.data(await browser.client.signUp.email(body));
	const second = t.data(await browser.client.signUp.email({ ...body, name: "Imposter", image: "https://app.example.com/x.png" }));
	t.check(Object.keys(first.user).sort().join() === Object.keys(second.user).sort().join(), "both have the same members");
	for (const extra of [{}, { invitedBy: null }, { score: 7 }, { nickname: "x" }]) {
		await browser.request("/sign-up/email", { json: { email: "ada@example.com", password, name: "Ada", ...extra }, label: `known ${JSON.stringify(extra)}` });
		await browser.request("/sign-up/email", { json: { email: `${Object.keys(extra)[0] ?? "none"}@example.com`, password, name: "Ada", ...extra }, label: `new ${JSON.stringify(extra)}` });
	}
	t.check(!browser.jar.size, "nobody is signed in");
});

scenario("email-at-once", "change an unverified address at once", async (t) => {
	const browser = t.browser();
	for (const email of ["ada@example.com", "taken@example.com"]) t.data(await browser.client.signUp.email({ email, password, name: "Ada" }));
	t.data(await browser.client.signIn.email({ email: "ada@example.com", password, rememberMe: false }));
	t.data(await browser.client.changeEmail({ newEmail: "taken@example.com" }));
	t.data(await browser.client.changeEmail({ newEmail: "Byron@example.com", callbackURL: "/settings?a=1&b=2" }));
	t.check(t.data(await browser.client.getSession()).user.email === "byron@example.com", "changed");
	t.error(await browser.client.signIn.email({ email: "ada@example.com", password }));
	const mail = await t.mail("verification-email");
	t.status(await t.browser().open(mail.url), 302);
	t.check((await t.db.row("user", { email: "byron@example.com" })).emailVerified, "verified");
	t.data(await browser.client.getSession({ query: { disableCookieCache: true } }));
	t.data(await browser.client.changeEmail({ newEmail: "third@example.com" }));
	t.check(t.data(await browser.client.getSession()).user.email === "byron@example.com", "a verified address needs a proof");
	const change = await t.mail("verification-email", (m) => m.to === "third@example.com");
	const reply = t.status(await browser.request(`/verify-email?token=${change.token}`), 200);
	t.check(t.data(await browser.client.getSession()).user.email === "third@example.com", "changed");
	t.observe("body", reply.body);
});

scenario("email-at-once", "tokens of older versions and foreign tokens", async (t) => {
	const browser = t.browser();
	for (const email of ["ada@example.com", "bob@example.com"]) t.data(await browser.client.signUp.email({ email, password, name: "Ada" }));
	const { user } = t.data(await browser.client.signIn.email({ email: "ada@example.com", password }));
	const verify = async (label: string, claims: Record<string, unknown>, options: { secret?: string; alg?: string; expiresIn?: number; callbackURL?: string } = {}) => {
		const { secret = t.secret, alg = "HS256", expiresIn = 3600, callbackURL } = options;
		const now = Math.floor(t.now() / 1000);
		const token = await new SignJWT(claims).setProtectedHeader({ alg }).setIssuedAt(now).setExpirationTime(now + expiresIn).sign(new TextEncoder().encode(secret));
		return browser.request(`/verify-email?token=${token}${callbackURL ? `&callbackURL=${encodeURIComponent(callbackURL)}` : ""}`, { label });
	};
	await verify("other secret", { email: "ada@example.com" }, { secret: "another-secret-0123456789-abcdefghijklmnopqrstuvwxyz" });
	await verify("other algorithm", { email: "ada@example.com" }, { alg: "HS512" });
	await verify("unknown address", { email: "nobody@example.com" }, { callbackURL: "/done?a=%2F&b#top" });
	await verify("another user", { email: "ada@example.com", userId: "x" });
	await verify("change without user", { email: "ada@example.com", updateTo: "new@example.com" });
	await verify("change of an unknown user", { email: "ada@example.com", updateTo: "new@example.com", userId: "x" });
	await verify("change of another address", { email: "bob@example.com", updateTo: "new@example.com", userId: user.id });
	await verify("change of an unverified user", { email: "ada@example.com", updateTo: "new@example.com", userId: user.id, requestType: "change-email-verification" });
	await verify("change without a purpose", { email: "new@example.com", updateTo: "newer@example.com", userId: user.id });
	t.check(t.data(await browser.client.getSession()).user.email === "newer@example.com", "changed");
	t.status(await browser.open((await t.mail("verification-email", (m) => m.to === "newer@example.com")).url), 302);
	await verify("confirmation", { email: "newer@example.com", updateTo: "newest@example.com", userId: user.id, requestType: "change-email-confirmation" });
	await verify("verified without user", { email: "newer@example.com" });
	await verify("without user", { email: "bob@example.com" });
});
