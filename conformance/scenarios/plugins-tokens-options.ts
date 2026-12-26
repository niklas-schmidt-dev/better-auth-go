import { type Context, interop, scenario } from "../src/scenario.ts";
import type { Browser } from "../src/browser.ts";
import type { World } from "../src/world/index.ts";

// Options and edge cases of the plugins for tokens and external sign-in, beyond
// those in plugins-tokens.ts and plugins-sign-in.ts.

type Start = Record<string, unknown>;

const begin = async (t: Context, browser: Browser, provider: string, more: Start = {}) =>
	t.data(await browser.client.signIn.social({ provider, callbackURL: "/dashboard", newUserCallbackURL: "/welcome", errorCallbackURL: "/failed", ...more })).url as string;

scenario("jwt-session-cache", "cached sessions are signed with the published keys", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const cached = browser.cookie("better-auth.session_data");
	t.check(cached?.split(".").length === 3, "a JWT");
	const { token } = t.data(await browser.client.token());
	t.status(await browser.request("/jwks"), 200);
	await browser.request("/get-session", { label: "from the cookie" });
	const other = t.browser();
	await t.signUp(other, "bob@example.com", "Bob");
	const mixed = browser.clone();
	mixed.jar.set("better-auth.session_data", other.jar.get("better-auth.session_data")!);
	await mixed.request("/get-session", { label: "cache of another session" });
	const plain = browser.clone();
	plain.jar.set("better-auth.session_data", { ...plain.jar.get("better-auth.session_data")!, value: token } as any);
	await plain.request("/get-session", { label: "another token of the same key" });
	await t.call("verifyJWT", { body: { token: cached } });
	await t.call("signJWT", { body: { payload: { sub: "x", iss: "own", aud: ["a", "b"], exp: 4_000_000_000, nbf: 5, iat: 5, jti: "j" } } });
	await t.call("signJWT", { body: { payload: {} } });
	await t.call("signJWT", { body: {} });
	await t.call("signJWT", { body: { payload: { sub: "x" }, overrideOptions: { jwt: { issuer: "https://other.example.com", audience: "api" } } } });
	await t.advance("2m");
	await browser.request("/get-session", { label: "after the cookie has expired" });
});

const networks = (world: World) => {
	const claims = (authorization: string | undefined) => world.idp.identify(authorization?.replace(/^OAuth /, "Bearer "));
	const token = ({ body }: any) => world.idp.exchange(body ?? {});
	const answer = (find: (request: any) => any, value: (c: any) => unknown) => (request: any) => {
		const c = find(request);
		return c ? { json: value(c) } : { status: 401, json: { error: "invalid_token" } };
	};
	const bearer = (request: any) => claims(request.headers.authorization);
	const route = (routes: Record<string, (request: any) => any>) => (request: any) => routes[request.url.pathname]?.(request);
	world.on("api.gumroad.com", route({ "/oauth/token": token, "/v2/user": answer(bearer, (c) => ({ success: true, user: { user_id: "gum-1", name: c.name, email: c.email, profile_url: c.picture } })) }));
	world.on("api.hubapi.com", (request) => {
		if (request.url.pathname === "/oauth/v1/token") return token(request);
		return answer(() => claims(`Bearer ${request.url.pathname.split("/").pop()}`), (c) => ({ user: c.email, user_id: 4711, hub_id: 1 }))(request);
	});
	world.on("www.patreon.com", route({ "/api/oauth2/token": token, "/api/oauth2/v2/identity": answer(bearer, (c) => ({ data: { id: "pat-1", attributes: { full_name: c.name, email: c.email, image_url: c.picture, is_email_verified: c.email_verified } } })) }));
	world.on("oauth.yandex.com", route({ "/token": token }));
	world.on("login.yandex.ru", route({ "/info": answer(bearer, (c) => ({ id: "ya-1", login: "idpuser", default_email: c.email, real_name: c.name, default_avatar_id: "1/2-3", is_avatar_empty: false })) }));
};

for (const provider of ["gumroad", "hubspot", "line-jp", "patreon", "slack", "yandex", "okta", "auth0", "keycloak"]) {
	scenario("generic-oauth-helpers", provider, async (t) => {
		networks(t.world);
		const idp = provider === "keycloak" ? t.world.otherIdp : t.world.idp;
		const browser = t.browser();
		const url = await begin(t, browser, provider);
		t.observe("authorization URL", url);
		await browser.open(idp.approve(url));
		t.check(t.data(await browser.client.getSession())?.user, "signed in");
		const [account] = t.data(await browser.client.listAccounts());
		await browser.request("/account-info", { query: { accountId: account.id } });
		await browser.request("/refresh-token", { json: { accountId: account.id } });
		const again = t.browser();
		await again.open(idp.approve(await begin(t, again, provider)), { label: "second sign-in" });
	});
}

scenario("generic-oauth-helpers", "microsoft-entra-id is unusable without its discovery document", async (t) => {
	await t.browser().request("/sign-in/social", { json: { provider: "microsoft-entra-id", callbackURL: "/x" } });
});

scenario("generic-oauth-options", "a provider with every option", async (t) => {
	const browser = t.browser();
	const url = await begin(t, browser, "portal", { additionalParams: { audience: "chosen" }, loginHint: "ada", scopes: ["a", "a"] });
	t.observe("authorization URL", url);
	t.world.idp.expiresIn = undefined;
	await browser.open(t.world.idp.approve(url));
	const [account] = t.data(await browser.client.listAccounts());
	await browser.request("/get-access-token", { json: { accountId: account.id }, headers: { "x-org": "org-1" }, label: "not due" });
	await t.advance("61s");
	await browser.request("/get-access-token", { json: { accountId: account.id }, headers: { "x-org": "org-1" }, label: "due" });

	const unverified = t.browser();
	t.world.idp.claims = { sub: "2", email: "new@example.com", name: "New", email_verified: "false" };
	await unverified.open(t.world.idp.approve(await begin(t, unverified, "portal")), { label: "unverified address" });
	t.world.idp.claims = { sub: "3", email: "text@example.com", name: "Text", email_verified: "true" };
	const verified = t.browser();
	await verified.open(t.world.idp.approve(await begin(t, verified, "portal")), { label: "verified as text" });
	t.data(await verified.client.getSession());
	const issuer = t.browser();
	await issuer.open(t.world.idp.approve(await begin(t, issuer, "portal"), { iss: "https://evil.example.net" }), { label: "another issuer" });
	const right = t.browser();
	await right.open(t.world.idp.approve(await begin(t, right, "portal"), { iss: "https://idp.example.com" }), { label: "the right issuer" });
});

scenario("generic-oauth-options", "sign-in that starts at the provider", async (t) => {
	for (const [provider, query] of [["portal", "?code=foreign"], ["portal", "?code=foreign&state="], ["portal", "?state=unknown&code=x"], ["portal", ""], ["strict", "?code=foreign"], ["unknown", "?code=foreign"]] as const)
		await t.browser().open(`/callback/${provider}${query}`, { label: `${provider} ${query}` });
	const browser = t.browser();
	const { location } = await browser.open("/callback/portal?code=foreign", { label: "start" });
	await browser.open(t.world.idp.approve(location!), { label: "end" });
	t.check(t.data(await browser.client.getSession())?.user, "signed in");
});

scenario("generic-oauth-options", "plain OAuth", async (t) => {
	const refused = t.browser();
	const url = await begin(t, refused, "plain");
	t.observe("authorization URL", url);
	await refused.open(t.world.idp.approve(url), { label: "no implicit sign-up" });
	const browser = t.browser();
	await browser.open(t.world.idp.approve(await begin(t, browser, "plain", { requestSignUp: true })), { label: "requested sign-up" });
	const accounts = t.data(await browser.client.listAccounts());
	t.check(accounts[0].accountId === "idpuser", "the configured subject");
	t.world.idp.claims = { ...t.world.idp.claims, preferred_username: undefined };
	const nobody = t.browser();
	await nobody.open(t.world.idp.approve(await begin(t, nobody, "plain", { requestSignUp: true })), { label: "no subject" });
	await t.browser().request("/sign-in/social", { json: { provider: "plain", idToken: { token: "x" } } });
	await t.browser().request("/sign-in/social", { json: { provider: "empty", callbackURL: "/x" } });
});

scenario("generic-oauth-options", "posted ID tokens and logout", async (t) => {
	const idp = t.world.idp;
	const browser = t.browser();
	await browser.request("/sign-in/social", { json: { provider: "strict", idToken: { token: await idp.idToken("client"), accessToken: "of-somebody-else" } } });
	t.data(await browser.client.getSession());
	for (const [label, token] of [["other audience", await idp.idToken("other")], ["garbage", "garbage"], ["no email", await idp.idToken("client", { sub: "9", name: "x" })]] as const)
		await t.browser().request("/sign-in/social", { json: { provider: "strict", idToken: { token, accessToken: "x" } }, label });
	await browser.request("/sign-out", { json: { state: "s" } });
});

scenario("generic-oauth-options", "discovery that recovers", async (t) => {
	const start = (label: string) => t.browser().request("/sign-in/social", { json: { provider: "late", callbackURL: "/x" }, label });
	await start("down");
	const issuer = "https://idp.example.com";
	const document = { issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token`, userinfo_endpoint: `${issuer}/userinfo`, jwks_uri: "https://[bad" };
	t.world.on("late-idp.example.com", () => ({ cacheable: true, json: document }));
	await start("unusable");
	t.world.on("late-idp.example.com", () => ({ cacheable: true, json: { ...document, jwks_uri: "https://idp.example.com/jwks" } }));
	t.status(await start("up"), 200);
	const browser = t.browser();
	await browser.open(t.world.idp.approve(await begin(t, browser, "late")));
	t.data(await browser.client.getSession());
});

const proxied = (t: Context, callback: string, label: string, init: Record<string, unknown> = {}) => {
	const url = new URL(callback);
	return t.browser().request(`http://localhost:3000${url.pathname}${init.form ? "" : url.search}`, { ...init, headers: { host: "auth.example.com", "x-forwarded-proto": "https" }, label } as any);
};

scenario("oauth-proxy-shared-secret", "links, refusals and forms", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const link = t.data(await browser.client.linkSocial({ provider: "google", callbackURL: "/settings", errorCallbackURL: "/failed" })).url;
	const back = await proxied(t, t.world.idp.approve(link), "link on production");
	await t.browser().open(back.location!, { label: "without the state cookie" });
	t.status(await browser.open(back.location!, { label: "link on the preview" }), 302);
	t.check(t.data(await browser.client.listAccounts()).length === 2, "linked");

	const refused = t.browser();
	await proxied(t, t.world.idp.deny(await begin(t, refused, "google"), "access_denied", "No"), "denied");
	const { origin, pathname, searchParams } = new URL(t.world.idp.approve(await begin(t, refused, "google")));
	await proxied(t, `${origin}${pathname}?state=${encodeURIComponent(searchParams.get("state")!)}`, "no code");
	await proxied(t, `${origin}/api/auth/callback/github?code=x&state=${encodeURIComponent(searchParams.get("state")!)}`, "unknown provider");

	const slow = t.browser();
	const late = await proxied(t, t.world.idp.approve(await begin(t, slow, "google")), "slow on production");
	await t.advance("45s");
	await slow.open(late.location!, { label: "too late" });

	const posted = t.browser();
	const callback = new URL(t.world.idp.approve(await begin(t, posted, "google")));
	const reply = await proxied(t, callback.toString(), "form on production", { method: "POST", form: { code: callback.searchParams.get("code")!, state: callback.searchParams.get("state")! } });
	t.check(reply.location?.includes("profile="), "a profile");
	await posted.open(reply.location!, { label: "form on the preview" });
	t.data(await posted.client.getSession());

	const direct = t.browser();
	const url = t.data(await direct.client.signIn.social({ provider: "google", callbackURL: "/direct" }, { headers: { "x-skip-oauth-proxy": "1" } })).url;
	t.observe("without the proxy", url);
	await direct.open(t.world.idp.approve(url));
});

interop("oauth-proxy-shared-secret", "a link through another server", async (t) => {
	const browser = t.first.browser();
	await t.signUp(browser);
	const link = t.data(await browser.client.linkSocial({ provider: "google", callbackURL: "/settings" })).url;
	const callback = new URL(t.world.idp.approve(link));
	const back = await t.second.browser().request(`http://localhost:3000${callback.pathname}${callback.search}`, { headers: { host: "auth.example.com", "x-forwarded-proto": "https" }, label: "callback on production" });
	t.check((await browser.open(back.location!, { label: "profile on the preview" })).location === "/settings", "linked");
});

const tap = (t: Context, claims: Record<string, unknown>, label: string, audience = "tap-id") =>
	t.world.idp.idToken(audience, { ...t.world.idp.claims, ...claims }, "https://accounts.google.com").then((idToken) => t.browser().request("/one-tap/callback", { json: { idToken }, label }));

scenario("one-tap-domain", "settings of the provider apply", async (t) => {
	await tap(t, {}, "no domain");
	await tap(t, { hd: "other.example.com" }, "other domain");
	t.status(await tap(t, { hd: "company.example.com" }, "right domain"), 200);
	t.status(await tap(t, { hd: "company.example.com", name: "Renamed", picture: undefined }, "renamed"), 200);
	await tap(t, { hd: "company.example.com" }, "client id of the provider", "google-id");
	await tap(t, { hd: "company.example.com", sub: "2", email: "Text@Example.com", email_verified: "true", name: undefined }, "without a name");
});

scenario("one-tap-alone", "no provider and no sign-up", async (t) => {
	await tap(t, {}, "unknown user");
	await t.signUp(t.browser(), "idp.user@example.com");
	await tap(t, {}, "unverified local user");
	await t.db.update("user", { emailVerified: true }, { email: "idp.user@example.com" });
	t.status(await tap(t, {}, "verified local user"), 200);
});

const siweMessage = (address: string, chainId = 1) =>
	`localhost:3000 wants you to sign in with your Ethereum account:\n${address}\n\nSign in\n\nURI: http://localhost:3000\nVersion: 1\nChain ID: ${chainId}\nNonce: a1b2c3d4e5f6g7h8\nIssued At: 2026-01-01T00:00:00.000Z`;

scenario("siwe-email", "addresses of wallets", async (t) => {
	await t.signUp(t.browser(), "taken@example.com");
	const wallets = ["0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", "0x0000000000000000000000000000000000000001", "0x000000000000000000000000000000000000dEaD"];
	for (const [i, email] of ["Free@Example.com", "taken@example.com", "free@example.com"].entries()) {
		const browser = t.browser();
		await browser.request("/siwe/nonce", { json: {}, label: `nonce ${i}` });
		t.status(await browser.request("/siwe/verify", { json: { message: siweMessage(wallets[i]!), signature: "valid", email }, label: `wallet ${i}` }), 200);
		t.data(await browser.client.getSession());
	}
	for (const email of [undefined, "", "bad"]) await t.browser().request("/siwe/verify", { json: { message: siweMessage(wallets[0]!), signature: "valid", email }, label: `email ${email}` });
	const again = t.browser();
	await again.request("/siwe/nonce", { json: {} });
	await again.request("/siwe/verify", { json: { message: siweMessage(wallets[0]!, 10), signature: "valid", email: "other@example.com" }, label: "known wallet on another chain" });
});

scenario("device-authorization-codes", "codes, forms and owners", async (t) => {
	const device = t.browser();
	const first = t.status(await device.request("/device/code", { json: { client_id: "tv" } }), 200).body;
	t.check(first.device_code.length === 60 && first.user_code.length === 6 && first.interval === 3 && first.expires_in === 90, "configured lengths");
	const phone = t.browser();
	const { user } = await t.signUp(phone);
	const other = t.browser();
	await t.signUp(other, "eve@example.com");
	const bound = t.status(await device.request("/device/code", { form: { client_id: "tv", user_id: user.id, scope: "a b" }, label: "for a user" }), 200).body;
	await other.request("/device", { query: { user_code: bound.user_code }, label: "somebody else looks" });
	await other.request("/device/deny", { json: { userCode: bound.user_code }, label: "somebody else denies" });
	await phone.request("/device", { query: { user_code: `${bound.user_code.slice(0, 3)}-${bound.user_code.slice(3)}` }, label: "with a dash" });
	await phone.request("/device/approve", { json: { userCode: bound.user_code } });
	await phone.request("/device/deny", { json: { userCode: bound.user_code }, label: "deny after approval" });
	await device.request("/device/token", { json: { grant_type: "urn:ietf:params:oauth:grant-type:device_code", device_code: bound.device_code, client_id: "tv" } });
	await phone.request("/device/approve", { json: { userCode: first.user_code }, label: "not looked up" });
	for (const json of [{ client_id: "" }, { client_id: "tv", scope: "" }, { client_id: "tv", user_id: "" }, { client_id: "tv", scope: 5 }, { client_id: "tv", resource: ["x"], unknown: 1 }]) await device.request("/device/code", { json, label: JSON.stringify(json) });
});
