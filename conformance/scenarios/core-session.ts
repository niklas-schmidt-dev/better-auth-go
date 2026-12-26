import { password, scenario } from "../src/scenario.ts";

const token = "better-auth.session_token";
const data = "better-auth.session_data";

scenario("sessions", "list and revoke", async (t) => {
	const first = t.browser();
	await t.signUp(first);
	const second = t.browser();
	second.headers = { "user-agent": "second device" };
	t.data(await second.client.signIn.email({ email: "ada@example.com", password }));
	const third = t.browser();
	t.data(await third.client.signIn.email({ email: "ada@example.com", password }));
	const stranger = t.browser();
	await t.signUp(stranger, "eve@example.com");

	const sessions = t.data(await first.client.listSessions());
	t.check(sessions.length === 3, "three sessions");
	const target = t.data(await second.client.getSession()).session.token;
	t.data(await stranger.client.revokeSession({ token: target }));
	t.check(t.data(await second.client.getSession()) !== null, "strangers cannot revoke it");
	t.data(await first.client.revokeSession({ token: target }));
	t.check(t.data(await second.client.getSession()) === null, "revoked");
	t.data(await first.client.revokeSession({ token: "unknown" }));
	await first.request("/revoke-session", { json: {} });
	t.data(await first.client.revokeOtherSessions());
	t.check(t.data(await third.client.getSession()) === null, "others are revoked");
	t.check(t.data(await first.client.getSession()) !== null, "the current one stays");
	t.data(await first.client.revokeSession({ token: t.data(await first.client.getSession()).session.token }));
	t.check(t.data(await first.client.getSession()) === null, "revoking the current one signs out");
	t.data(await third.client.signIn.email({ email: "ada@example.com", password }));
	t.data(await third.client.revokeSessions());
	t.check((await t.db.rows("session")).length === 1, "only the stranger is left");
	for (const [method, path] of [["GET", "/list-sessions"], ["POST", "/revoke-session"], ["POST", "/revoke-sessions"], ["POST", "/revoke-other-sessions"], ["POST", "/update-session"], ["POST", "/update-user"]] as const) {
		t.status(await t.browser().request(path, { method, json: method === "POST" ? { token: "x" } : undefined }), 401);
	}
});

scenario("sessions", "refresh and expiry", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const start = t.data(await browser.client.getSession()).session.expiresAt;
	await t.advance("5m");
	t.check(String(t.data(await browser.client.getSession()).session.expiresAt) === String(start), "not refreshed before updateAge");
	await t.advance("6m");
	await browser.request("/get-session?disableRefresh=true");
	t.check(String(t.data(await browser.client.getSession()).session.expiresAt) !== String(start), "refreshed after updateAge");
	await t.advance("59m");
	t.check(t.data(await browser.client.getSession()) !== null, "still valid");
	await t.advance("61m");
	t.check(t.data(await browser.client.getSession()) === null, "expired");
	t.check((await t.db.rows("session")).length === 0, "and deleted");
	t.check(!browser.cookie(token), "the cookie is cleared");
});

scenario("sessions", "sessions that are not remembered do not refresh", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	t.data(await browser.client.signIn.email({ email: "ada@example.com", password, rememberMe: false }));
	await t.advance("23h");
	t.data(await browser.client.getSession());
	await t.advance("2h");
	t.check(t.data(await browser.client.getSession()) === null, "expired after a day");
});

scenario("sessions", "fresh sessions", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	t.data(await browser.client.listSessions());
	await t.advance("6m");
	t.error(await browser.client.listSessions(), "SESSION_NOT_FRESH", 403);
	t.error(await browser.client.deleteUser({}));
	t.error(await browser.client.deleteUser({ password: "wrong password" }), "INVALID_PASSWORD");
	t.data(await browser.client.deleteUser({ password }));
	t.check((await t.db.rows("user")).length === 0, "deleted");
});

scenario("sessions", "update session", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	t.data(await browser.client.updateSession({ device: "laptop" }));
	t.check(t.data(await browser.client.getSession()).session.device === "laptop", "updated");
	for (const json of [{}, { risk: 5 }, { device: 5 }, { device: null }, { unknown: 1 }, { userId: "x" }, { token: "x" }, { expiresAt: "2030-01-01T00:00:00Z" }, [], "x"]) await browser.request("/update-session", { json, label: `update-session ${JSON.stringify(json)}` });
	t.data(await browser.client.getSession());
});

scenario("sessions", "expired sessions are not listed", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const other = t.browser();
	const { token: old } = t.data(await other.client.signIn.email({ email: "ada@example.com", password }));
	await t.db.update("session", { expiresAt: new Date(t.now() - 1000) }, { token: old });
	t.check(t.data(await browser.client.listSessions()).length === 1, "one is left");
	t.check(t.data(await other.client.getSession()) === null, "expired");
});

scenario("sessions", "the user is gone", async (t) => {
	const browser = t.browser();
	const { user } = await t.signUp(browser);
	await t.db.delete("session", { userId: user.id });
	t.check(t.data(await browser.client.getSession()) === null, "no session");
	await browser.request("/update-user", { json: { name: "x" } });
});

scenario("deferred-refresh", "GET reads, POST refreshes", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const reply = t.status(await browser.request("/get-session"), 200);
	t.check(reply.body.needsRefresh === false, "nothing to do yet");
	await t.advance("11m");
	t.check((await browser.request("/get-session")).body.needsRefresh === true, "a refresh is due");
	t.status(await browser.request("/get-session", { method: "POST" }), 200);
	t.check((await browser.request("/get-session")).body.needsRefresh === false, "done");
	await t.advance("2h");
	await browser.request("/get-session");
	t.check((await t.db.rows("session")).length === 1, "GET does not delete");
	await browser.request("/get-session", { method: "POST" });
	await t.browser().request("/get-session", { method: "POST" });
});

for (const strategy of ["compact", "jwt", "jwe"]) {
	const config = `cookie-cache-${strategy}`;

	scenario(config, "the cookie answers without the database", async (t) => {
		const browser = t.browser();
		await t.signUp(browser);
		t.check(browser.cookie(data), "a data cookie is set");
		await t.db.update("user", { name: "Changed" }, { email: "ada@example.com" });
		t.check(t.data(await browser.client.getSession()).user.name === "Ada Lovelace", "cached");
		t.check(t.data(await browser.client.getSession({ query: { disableCookieCache: true } })).user.name === "Changed", "not cached");
		t.check(t.data(await browser.client.getSession()).user.name === "Changed", "the cache is renewed");
		await t.db.update("user", { name: "Again" }, { email: "ada@example.com" });
		await t.advance("61s");
		t.check(t.data(await browser.client.getSession()).user.name === "Again", "the cache expires");
	});

	scenario(config, "revoked sessions", async (t) => {
		const browser = t.browser();
		await t.signUp(browser);
		const other = t.browser();
		t.data(await other.client.signIn.email({ email: "ada@example.com", password }));
		t.data(await browser.client.revokeOtherSessions());
		t.check(t.data(await other.client.getSession()) !== null, "the cache still answers");
		// Sensitive endpoints ask the database.
		t.error(await other.client.changePassword({ currentPassword: password, newPassword: "a new password" }), "UNAUTHORIZED", 401);
		await other.request("/update-user", { json: { name: "Ghost" } });
		await other.request("/update-session", { json: { theme: "dark" } });
		await t.advance("61s");
		t.check(t.data(await other.client.getSession()) === null, "gone");
	});

	scenario(config, "tampered and missing cookies", async (t) => {
		const browser = t.browser();
		await t.signUp(browser);
		const value = browser.cookie(data)!;
		for (const [label, forged] of Object.entries({
			garbage: "garbage",
			empty: "",
			truncated: value.slice(0, -5),
			extended: `${value}x`,
			"changed byte": value.slice(0, 40) + (value[40] === "A" ? "B" : "A") + value.slice(41),
		})) {
			const other = browser.clone();
			other.setCookie(data, forged);
			await other.request("/get-session", { label: `data cookie: ${label}` });
		}
		const only = browser.clone();
		only.setCookie(token, undefined);
		t.check(t.data(await only.client.getSession()) === null, "the data cookie alone is not enough");
		// The cache of one user next to the session of another.
		const eve = t.browser();
		await t.signUp(eve, "eve@example.com", "Eve");
		const mixed = eve.clone();
		mixed.setCookie(data, value);
		t.check(t.data(await mixed.client.getSession()).user.name === "Eve", "the session token decides");
	});

	scenario(config, "large sessions are split", async (t) => {
		const browser = t.browser();
		t.data(await browser.client.signUp.email({ email: "ada@example.com", password, name: "A".repeat(4000), image: `https://app.example.com/${"i".repeat(3000)}` }));
		t.check(browser.cookie(`${data}.0`), "chunks");
		await t.db.update("user", { name: "Changed" }, { email: "ada@example.com" });
		t.check(t.data(await browser.client.getSession()).user.name.length === 4000, "read back from the chunks");
		t.data(await browser.client.updateUser({ name: "Short", image: "https://app.example.com/i.png" }));
		t.check(!browser.cookie(`${data}.0`) && browser.cookie(data), "chunks are cleaned up");
		t.data(await browser.client.getSession());
		t.data(await browser.client.signOut());
	});

	scenario(config, "updates renew the cookie", async (t) => {
		const browser = t.browser();
		await t.signUp(browser);
		t.data(await browser.client.updateUser({ name: "Countess" }));
		t.check(t.data(await browser.client.getSession()).user.name === "Countess", "visible at once");
		t.data(await browser.client.updateSession({ theme: "dark" }));
		t.check(t.data(await browser.client.getSession()).session.theme === "dark", "visible at once");
		t.data(await browser.client.changePassword({ currentPassword: password, newPassword: "a new password", revokeOtherSessions: true }));
		t.data(await browser.client.getSession());
		t.data(await browser.client.signIn.email({ email: "ada@example.com", password: "a new password", rememberMe: false }));
		t.data(await browser.client.getSession());
	});
}
