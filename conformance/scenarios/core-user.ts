import { password, scenario } from "../src/scenario.ts";
import { social } from "./core-social.ts";

scenario("basic", "update user", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	t.data(await browser.client.updateUser({ name: "Ada Byron", image: "https://app.example.com/a.png" }));
	t.data(await browser.client.getSession());
	t.data(await browser.client.updateUser({ image: null }));
	t.data(await browser.client.getSession());
	for (const json of [{}, { email: "new@example.com" }, { name: 5 }, { name: null }, { name: "" }, { image: "" }, { id: "x" }, { emailVerified: true }, { createdAt: "2020-01-01T00:00:00Z" }, { unknown: "x" }, { name: "Ok", unknown: "x" }, [], "x", null]) {
		await browser.request("/update-user", { json, label: `update-user ${JSON.stringify(json)}` });
	}
	t.data(await browser.client.getSession());
});

scenario("basic", "change password", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const other = t.browser();
	t.data(await other.client.signIn.email({ email: "ada@example.com", password }));
	t.error(await browser.client.changePassword({ currentPassword: "wrong password", newPassword: "a new password" }), "INVALID_PASSWORD");
	t.error(await browser.client.changePassword({ currentPassword: password, newPassword: "short" }), "PASSWORD_TOO_SHORT");
	t.data(await browser.client.changePassword({ currentPassword: password, newPassword: "a new password" }));
	t.check(t.data(await other.client.getSession()) !== null, "other sessions stay");
	const { token } = t.data(await browser.client.changePassword({ currentPassword: "a new password", newPassword: "yet another one", revokeOtherSessions: true }));
	t.check(token, "a new session");
	t.check(t.data(await other.client.getSession()) === null, "other sessions are revoked");
	t.check(t.data(await browser.client.getSession()).session.token === token, "this browser has the new one");
	await browser.request("/change-password", { json: {} });
	await browser.request("/change-password", { json: { currentPassword: "yet another one", newPassword: "yet another one", revokeOtherSessions: "yes" } });
	await browser.request("/verify-password", { json: { password: "yet another one" } });
	await browser.request("/verify-password", { json: { password } });
	await t.browser().request("/change-password", { json: { currentPassword: password, newPassword: "a new password" } });
});

scenario("basic", "change email", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	await t.signUp(t.browser(), "taken@example.com");
	t.data(await browser.client.changeEmail({ newEmail: "byron@example.com", callbackURL: "/settings" }));
	const mail = await t.mail("verification-email");
	t.data(await browser.client.changeEmail({ newEmail: "taken@example.com" }));
	t.error(await browser.client.changeEmail({ newEmail: "ADA@example.com" }));
	await browser.request("/change-email", { json: { newEmail: "bad" } });
	await browser.request("/change-email", { json: {} });
	await browser.request("/change-email", { json: { newEmail: "x@example.com", callbackURL: "https://evil.example.net" } });
	const stranger = t.browser();
	t.data(await stranger.client.signIn.email({ email: "taken@example.com", password }));
	t.status(await stranger.open(mail.url), 302); // Somebody else's session.
	t.status(await browser.open(mail.url), 302);
	t.check(t.data(await browser.client.getSession()).user.email === "byron@example.com", "changed");
	await browser.open(mail.url);
});

scenario("basic", "delete user", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	await t.signUp(t.browser(), "bob@example.com");
	t.error(await browser.client.deleteUser({ password: "wrong password" }), "INVALID_PASSWORD");
	await browser.request("/delete-user", { json: { token: "x" } });
	t.data(await browser.client.deleteUser({}));
	t.check((await t.db.rows("user")).length === 1 && (await t.db.rows("account")).length === 1 && (await t.db.rows("session")).length === 1, "only the other user is left");
	await browser.request("/delete-user", { json: {} });
	t.error(await browser.client.signIn.email({ email: "ada@example.com", password }));
	await t.signUp(browser);
});

scenario("additional-fields", "schema", async (t) => {
	t.observe("structure", await t.db.structure());
});

scenario("additional-fields", "input, output and defaults", async (t) => {
	const browser = t.browser();
	const base = { email: "ada@example.com", password, name: "Ada" };
	for (const fields of [{}, { plan: "pro", role: "admin" }]) {
		await t.browser().request("/sign-up/email", { json: { ...base, email: `${Object.keys(fields).join("-") || "none"}@example.com`, ...fields }, label: `sign-up ${JSON.stringify(fields)}` });
	}
	t.data(await browser.client.signUp.email({ ...base, plan: "pro", nickname: "countess", age: 36, newsletter: false, birthday: "1815-12-10T00:00:00.000Z", tags: ["math", "poetry"], apiSecret: "secret", settings: { theme: "dark", nested: [1, null] } }));
	const session = t.data(await browser.client.getSession());
	t.check(session.user.plan === "pro" && session.user.apiSecret === undefined, "hidden fields are not returned");
	t.data(await browser.client.updateUser({ nickname: null, age: 37, tags: [], settings: null }));
	t.data(await browser.client.getSession());
	for (const fields of [{ role: "admin" }, { plan: "free" }, { nickname: "" }, { birthday: null }]) await browser.request("/update-user", { json: fields, label: `update ${JSON.stringify(fields)}` });
	t.data(await browser.client.updateSession({ deviceName: "laptop" }));
	t.data(await browser.client.getSession());
	t.data(await browser.client.listSessions());
	t.data(await browser.client.listAccounts());
	await browser.request("/sign-up/email", { form: { email: "form@example.com", password, name: "Form", plan: "free" } });
});

// Upstream leaves these to the database, so the outcome depends on it.
scenario("additional-fields", "values of the wrong type", async (t) => {
	const base = { password, name: "Ada", plan: "pro" };
	for (const [i, fields] of [{ plan: "enterprise" }, { plan: 5 }, { age: "old" }, { newsletter: "yes" }, { birthday: "not a date" }, { tags: "one" }, { nickname: 5 }].entries()) {
		await t.browser().request("/sign-up/email", { json: { ...base, email: `user-${i}@example.com`, ...fields }, label: `sign-up ${JSON.stringify(fields)}` });
	}
	const browser = t.browser();
	await t.signUp(browser, undefined, undefined, { plan: "pro" });
	for (const fields of [{ plan: "enterprise" }, { plan: null }, { age: "x" }, { age: 1.5 }, { newsletter: null }]) await browser.request("/update-user", { json: fields, label: `update ${JSON.stringify(fields)}` });
	// All values of a form are text.
	await browser.request("/sign-up/email", { form: { email: "form@example.com", password, name: "Form", plan: "free", age: "36", newsletter: "false" } });
});

scenario("hooks", "request and database hooks", async (t) => {
	const browser = t.browser();
	t.error(await browser.client.signUp.email({ email: "x@blocked.example.com", password, name: "X" }), "DOMAIN_BLOCKED");
	t.data(await browser.client.signUp.email({ email: "ada@example.com", password, name: "rewrite" }));
	const session = t.data(await browser.client.getSession());
	t.check(session.user.name === "Rewritten" && session.user.image?.includes("default.png") && session.session.userAgent === "set by hook", "hooks change the data");
	await browser.client.signUp.email({ email: "veto@example.com", password, name: "veto" });
	await browser.client.signUp.email({ email: "reject@example.com", password, name: "reject" });
	t.data(await browser.client.updateUser({ name: "Ada" }));
	await browser.client.updateUser({ name: "veto" });
	t.data(await browser.client.getSession());
	const reply = await browser.request("/ok");
	t.check(reply.headers.get("x-after-hook") === "yes", "after hooks can set headers");
	await browser.request("/nope");
	t.data(await browser.client.signOut());
	t.data(await browser.client.signIn.email({ email: "ada@example.com", password }));
	t.data(await browser.client.deleteUser({}));
	const other = t.browser();
	t.data(await other.client.signUp.email({ email: "bob@example.com", password, name: "undeletable" }));
	await other.client.deleteUser({});
});

for (const config of ["uuid-ids", "serial-ids", "hashed-identifiers"]) {
	scenario(config, "schema", async (t) => {
		t.observe("structure", await t.db.structure());
	});

	scenario(config, "account lifecycle", async (t) => {
		const browser = t.browser();
		const { user } = await t.signUp(browser);
		t.check(typeof user.id === "string", "ids are strings");
		t.observe("shape of ids", user.id.replace(/[0-9a-f]/g, "x"));
		await t.signUp(t.browser(), "bob@example.com");
		t.data(await browser.client.getSession());
		t.data(await browser.client.listSessions());
		t.data(await browser.client.listAccounts());
		t.data(await browser.client.requestPasswordReset({ email: "ada@example.com", redirectTo: "/reset" }));
		const mail = await t.mail("reset-password");
		await browser.open(mail.url);
		t.observe("stored identifier", (await t.db.rows("verification")).map((v) => v.identifier.replace(/[A-Za-z0-9_-]{20,}/, (m: string) => `<${m.length}>`)));
		t.data(await browser.client.resetPassword({ newPassword: "a new password", token: mail.token }));
		t.data(await browser.client.signIn.email({ email: "ada@example.com", password: "a new password" }));
		t.data(await browser.client.deleteUser({}));
		t.check((await t.db.rows("user")).length === 1, "deleted");
	});
}

scenario("secure", "cookies on https with a custom prefix", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	t.observe("cookie names", [...browser.jar.keys()].sort());
	t.data(await browser.client.getSession());
	t.data(await browser.client.requestPasswordReset({ email: "ada@example.com", redirectTo: "/reset" }));
	const mail = await t.mail("reset-password");
	t.check(mail.url.startsWith("https://auth.example.com/"), "links use https");
	t.data(await browser.client.signOut());
	t.check((await social(t, browser, "google", { errorCallbackURL: undefined })).location === "/dashboard", "social sign-in");
	const [account] = t.data(await browser.client.listAccounts());
	t.data(await browser.client.getAccessToken({ accountId: account.id }));
	const row = await t.db.row("account", { providerId: "google" });
	t.observe("envelope", String(row.accessToken).replace(/[0-9a-f]{16,}/g, "<hex>"));
	await browser.request("/update-user", { json: { name: "X" }, headers: { origin: "http://auth.example.com" } });
});

scenario("rate-limit", "limits per path and address", async (t) => {
	const browser = t.browser();
	const wrong = { json: { email: "nobody@example.com", password: "wrong password" } };
	for (let i = 0; i < 3; i++) t.status(await browser.request("/sign-in/email", wrong), 401);
	const limited = t.status(await browser.request("/sign-in/email", wrong), 429);
	t.check(limited.headers.get("x-retry-after"), "says when to retry");
	t.status(await browser.request("/sign-in/email", { ...wrong, headers: { "x-forwarded-for": "198.51.100.77" } }), 401);
	await t.advance("11s");
	t.status(await browser.request("/sign-in/email", wrong), 401);
	for (let i = 0; i < 3; i++) await browser.request("/get-session", { label: `get-session ${i}` });
	for (let i = 0; i < 2; i++) await browser.request("/list-sessions", { label: `list-sessions ${i}` });
	for (let i = 0; i < 2; i++) await browser.request("/list-accounts", { label: `list-accounts ${i}` });
	for (let i = 0; i < 8; i++) t.status(await browser.request("/ok"), 200);
	for (let i = 0; i < 6; i++) await browser.request("/error", { label: `error ${i}` });
	for (let i = 0; i < 6; i++) await browser.request("/nope", { label: `nope ${i}` });
	for (let i = 0; i < 4; i++) await browser.request("/sign-up/email", { json: {}, label: `sign-up ${i}` });
	for (let i = 0; i < 4; i++) await browser.request("/request-password-reset", { json: { email: "x@example.com" }, label: `reset ${i}` });
});

scenario("rate-limit", "how the address is found", async (t) => {
	const wrong = { json: { email: "nobody@example.com", password: "wrong password" } };
	const burst = async (label: string, headers: Record<string, string | null>[]) => {
		const statuses = [];
		for (const h of headers) statuses.push((await t.browser().request("/sign-in/email", { ...wrong, headers: h, label })).status);
		t.observe(label, statuses);
	};
	await burst("header that comes first", Array.from({ length: 4 }, (_, i) => ({ "x-client-ip": "203.0.113.50", "x-forwarded-for": `198.51.100.${i}` })));
	await burst("trusted proxies are skipped", Array.from({ length: 4 }, (_, i) => ({ "x-forwarded-for": `10.0.0.${i}, 203.0.113.60, 192.0.2.${i}` })));
	await burst("addresses of one ipv6 network", Array.from({ length: 4 }, (_, i) => ({ "x-forwarded-for": `2001:db8:77:1::${i + 1}` })));
	await burst("addresses of several ipv6 networks", Array.from({ length: 4 }, (_, i) => ({ "x-forwarded-for": `2001:db8:78:${i}::1` })));
});

scenario("rate-limit-database", "schema", async (t) => {
	t.observe("structure", await t.db.structure());
});

scenario("rate-limit-database", "counters in the database", async (t) => {
	const browser = t.browser();
	const wrong = { json: { email: "nobody@example.com", password: "wrong password" } };
	for (let i = 0; i < 3; i++) t.status(await browser.request("/sign-in/email", wrong), 401);
	t.status(await browser.request("/sign-in/email", wrong), 429);
	await t.advance("4s");
	t.status(await browser.request("/sign-in/email", wrong), 429);
	await t.advance("7s");
	t.status(await browser.request("/sign-in/email", wrong), 401);
	await browser.request("/ok");
	const replies = await t.parallel(Array.from({ length: 9 }, () => () => t.browser().request("/ok", { headers: { "x-forwarded-for": "198.51.100.99" } })));
	t.observe("concurrent requests", replies.map((r) => r.status).sort());
});

scenario("secondary-storage", "sessions live in redis", async (t) => {
	t.observe("structure", await t.db.structure());
	const browser = t.browser();
	await t.signUp(browser);
	const other = t.browser();
	t.data(await other.client.signIn.email({ email: "ada@example.com", password }));
	t.check(t.data(await browser.client.listSessions()).length === 2, "two sessions");
	t.data(await browser.client.updateUser({ name: "Countess" }));
	t.check(t.data(await other.client.getSession()).user.name === "Countess", "other sessions see it");
	t.data(await browser.client.revokeOtherSessions());
	t.check(t.data(await other.client.getSession()) === null, "revoked");
	t.data(await browser.client.requestPasswordReset({ email: "ada@example.com", redirectTo: "/reset" }));
	const mail = await t.mail("reset-password");
	await browser.open(mail.url);
	t.data(await browser.client.resetPassword({ newPassword: "a new password", token: mail.token }));
	t.error(await browser.client.resetPassword({ newPassword: "a new password", token: mail.token }), "INVALID_TOKEN");
	t.data(await browser.client.signOut());
	t.check(t.data(await browser.client.getSession()) === null, "signed out");
	for (let i = 0; i < 4; i++) await t.browser().request("/sign-in/email", { json: { email: "nobody@example.com", password }, headers: { "x-forwarded-for": "198.51.100.5" }, label: `limited ${i}` });
});

scenario("secondary-storage", "delete user", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const other = t.browser();
	t.data(await other.client.signIn.email({ email: "ada@example.com", password }));
	t.data(await browser.client.deleteUser({}));
	t.check(t.data(await other.client.getSession()) === null, "all sessions are gone");
});
