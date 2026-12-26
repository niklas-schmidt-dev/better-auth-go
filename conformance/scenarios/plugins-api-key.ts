import { totp } from "../src/authenticator.ts";
import { type Context, interop, password, scenario } from "../src/scenario.ts";

// Rules of API keys that plugins-tokens.ts does not reach, for all stores.

const day = 86_400;

async function setup(t: Context) {
	const browser = t.browser();
	const { user } = await t.signUp(browser);
	const create = async (body: Record<string, unknown>) => t.status(await t.call("createApiKey", { body: { userId: user.id, ...body } }), 200).body;
	const verify = (key: string, label: string, more: Record<string, unknown> = {}) => t.call("verifyApiKey", { body: { key, ...more } }).then((r) => (t.observe(label, [r.body.valid, r.body.error?.code ?? null, r.body.key?.remaining ?? null, r.body.key?.requestCount ?? null]), r));
	return { browser, user, create, verify };
}

for (const config of ["api-key-secondary", "api-key-fallback", "api-key-admin"]) {
	scenario(config, "limits", async (t) => {
		const { browser, create, verify } = await setup(t);
		const key = await create({ remaining: 5, refillAmount: 2, refillInterval: 3_600_000, permissions: { files: ["read"] }, metadata: { nested: { a: [1, null, "2020-01-01T00:00:00.000Z"] } } });
		for (let i = 0; i < 4; i++) await verify(key.key, `use ${i}`);
		await browser.request("/api-key/get", { query: { id: key.id }, label: "after a refused use" });
		await t.advance("61s");
		await verify(key.key, "in the next window");
		await verify(key.key, "used up");
		await verify(key.key, "used up again");
		await t.advance("61m");
		await verify(key.key, "after the refill");
		await verify(key.key, "lacks a permission", { permissions: { files: ["write"] } });
		await verify(key.key, "no permission asked for", { permissions: {} });
		const once = await create({ remaining: 1, rateLimitEnabled: false });
		await verify(once.key, "the only use");
		await verify(once.key, "too many");
		await verify(once.key, "gone");
		await browser.request("/api-key/list", { query: { sortBy: "createdAt" } });
		const free = await create({ rateLimitEnabled: false, rateLimitMax: 1 });
		for (let i = 0; i < 3; i++) await verify(free.key, `without a limit ${i}`);
	});

	scenario(config, "manage keys", async (t) => {
		const { browser, user, verify } = await setup(t);
		const a = (await browser.request("/api-key/create", { json: { name: "a", expiresIn: 2 * day, metadata: ["list"] } })).body;
		await t.advance("1s");
		const b = (await browser.request("/api-key/create", { json: { name: "b", prefix: "b-" } })).body;
		const c = (await browser.request("/api-key/create", { json: { name: "c", metadata: { since: "2024-01-01T00:00:00Z", constructor: "x" } } })).body;
		for (const query of ["sortBy=name&sortDirection=desc", "sortBy=name&limit=1&offset=1", "sortBy=name&limit=0", "sortBy=name&offset=9", "configId=default&sortBy=name", "configId=nope", "sortBy=expiresAt&sortDirection=desc&limit=1"]) await browser.request(`/api-key/list?${query}`);
		for (const json of [{ keyId: b.id, name: "renamed" }, { keyId: b.id, enabled: false }, { keyId: b.id, metadata: { x: 1 } }, { keyId: b.id, metadata: null }, { keyId: b.id, metadata: "text" }, { keyId: b.id, expiresIn: null }, { keyId: b.id, expiresIn: 5 * day }, { keyId: b.id }, { keyId: b.id, name: "" }, { keyId: b.id, userId: "other", name: "x" }, { keyId: "nope", name: "x" }, { keyId: b.id, configId: "nope", name: "again" }]) await browser.request("/api-key/update", { json, label: `update ${JSON.stringify({ ...json, keyId: json.keyId === b.id })}` });
		await verify(b.key, "a disabled key");
		for (const body of [{ permissions: { files: ["read"] } }, { permissions: null }, { refillAmount: 5 }, { refillInterval: 5 }, { refillAmount: 5, refillInterval: 1000 }, { remaining: 3 }, { rateLimitMax: 9, rateLimitTimeWindow: 1000, rateLimitEnabled: false }]) await t.call("updateApiKey", { body: { keyId: c.id, userId: user.id, ...body } });
		await t.call("updateApiKey", { body: { keyId: c.id, name: "nobody" } });
		await t.call("updateApiKey", { body: { keyId: c.id, userId: "other", name: "x" } });
		await t.call("createApiKey", { body: { name: "nobody" } });
		await browser.request("/api-key/get", { query: { id: c.id } });
		if (config !== "api-key-admin") {
			await t.advance("2d");
			await t.advance("1m");
			const expired = await t.call("verifyApiKey", { body: { key: a.key } });
			t.check(expired.body.valid === false, "expired");
		}
		await browser.request("/api-key/delete", { json: { keyId: c.id } });
		await browser.request("/api-key/get", { query: { id: c.id }, label: "deleted" });
		await verify(c.key, "deleted");
		await browser.request("/api-key/list", { query: { sortBy: "name" }, label: "what is left" });
		await t.call("deleteAllExpiredApiKeys");
	});

	scenario(config, "a key instead of a session", async (t) => {
		const { browser } = await setup(t);
		const key = (await browser.request("/api-key/create", { json: { name: "k" } })).body.key;
		const program = t.browser();
		const headers = { "x-api-key": key };
		await program.request("/update-user", { json: { name: "Renamed" }, headers });
		await program.request("/api-key/create", { json: { name: "made by a key" }, headers });
		await program.request("/revoke-sessions", { json: {}, headers });
		await program.request("/get-session", { headers, label: "beyond the limit" });
		await program.request("/get-session", { headers: { "x-api-key": "short" } });
		await program.request("/get-session", { headers: { "x-api-key": "x".repeat(64) } });
		await browser.request("/get-session", { headers: { "x-api-key": "y".repeat(64) }, label: "a wrong key next to a session" });
	});
}

scenario("api-key-admin", "banned users", async (t) => {
	const { browser, user, create } = await setup(t);
	const key = await create({});
	await t.db.update("user", { banned: true }, { id: user.id });
	await browser.request("/api-key/delete", { json: { keyId: key.id } });
	await t.browser().request("/get-session", { headers: { "x-api-key": key.key } });
});

scenario("api-key-factors", "a key does not change how its owner signs in", async (t) => {
	const { browser, user } = await setup(t);
	const { key } = t.status(await t.call("createApiKey", { body: { userId: user.id } }), 200).body;
	const program = t.browser();
	const headers = { "x-api-key": key };
	const organization = t.data(await browser.client.organization.create({ name: "Acme", slug: "acme" }));
	await program.request("/organization/list", { headers });
	await program.request("/organization/invite-member", { json: { organizationId: organization.id, email: "eve@example.com", role: "member" }, headers });

	const phoneNumber = "+491701234567";
	t.data(await browser.client.phoneNumber.sendOtp({ phoneNumber }));
	await program.request("/phone-number/verify", { json: { phoneNumber, code: (await t.mail("phone-otp")).otp, updatePhoneNumber: true }, headers });

	await program.request("/two-factor/enable", { json: { password }, headers });
	await program.request("/two-factor/enable", { json: { password, method: "otp" }, headers });
	t.data(await browser.client.twoFactor.enable({ password, method: "otp" }));
	const { totpURI } = t.data(await browser.client.twoFactor.enable({ password }));
	await program.request("/two-factor/verify-totp", { json: { code: totp(totpURI, t.now()) }, headers });
	t.data(await browser.client.twoFactor.verifyTotp({ code: totp(totpURI, t.now()) }));
	await program.request("/two-factor/send-otp", { json: {}, headers });
	await program.request("/two-factor/generate-backup-codes", { json: { password }, headers });
	await program.request("/two-factor/disable", { json: { password }, headers });
});

for (const config of ["api-key-secondary", "api-key-fallback"]) {
	interop(config, "keys in redis", async (t) => {
		const a = t.first.browser();
		const { user } = await t.signUp(a);
		const make = (server: typeof t.first, name: string) => server.call("createApiKey", { body: { userId: user.id, name, remaining: 5, permissions: { files: ["read"] }, metadata: { env: name } } }).then((r) => t.status(r, 200).body);
		const one = await make(t.first, "one");
		const two = await make(t.second, "two");
		const b = t.second.take(a);
		for (const browser of [a, b]) {
			const { apiKeys } = t.data(await browser.client.apiKey.list({ query: { sortBy: "name" } }));
			t.check(apiKeys.length === 2, "both servers know both keys");
		}
		for (const key of [one, two]) {
			for (const [i, server] of [t.first, t.second, t.first].entries()) {
				const r = await server.call("verifyApiKey", { body: { key: key.key, permissions: { files: ["read"] } } });
				t.check(r.body.valid && r.body.key.remaining === 4 - i, "both count the same uses");
			}
			t.check((await t.second.call("verifyApiKey", { body: { key: key.key } })).body.error.code === "RATE_LIMITED", "both count the same window");
		}
		t.data(await b.client.apiKey.update({ keyId: one.id, name: "renamed" }));
		t.check(t.data(await a.client.apiKey.get({ query: { id: one.id } })).name === "renamed", "a change by the second server");
		t.data(await a.client.apiKey.delete({ keyId: two.id }));
		t.check((await t.second.call("verifyApiKey", { body: { key: two.key } })).body.valid === false, "a deletion by the first server");
	});
}
