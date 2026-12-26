import type { Browser } from "../src/browser.ts";
import { type Context, password, scenario } from "../src/scenario.ts";
import { networks } from "../src/world/social.ts";

/** Signs in through a provider and returns the reply of the callback. */
export async function social(t: Context, browser: Browser, provider: string, options: Record<string, unknown> = {}, change: (url: string) => string = (url) => url) {
	const { url } = t.data(await browser.client.signIn.social({ provider, callbackURL: "/dashboard", errorCallbackURL: "/failed", ...options }));
	return browser.open(change(t.world.idp.approve(url)));
}

scenario("social", "schema", async (t) => {
	t.observe("structure", await t.db.structure());
});

scenario("social", "sign up and in with google", async (t) => {
	const browser = t.browser();
	const first = t.status(await social(t, browser, "google", { newUserCallbackURL: "/welcome" }), 302);
	t.check(first.location === "/welcome", "new users go elsewhere");
	const session = t.data(await browser.client.getSession());
	t.check(session.user.email === "idp.user@example.com" && session.user.emailVerified, "the profile is stored");
	const other = t.browser();
	t.world.idp.claims.name = "Changed Name";
	t.check((await social(t, other, "google", { newUserCallbackURL: "/welcome" })).location === "/dashboard", "known users do not");
	t.check(t.data(await other.client.getSession()).user.name === "Idp User", "the profile is kept");
	t.check((await t.db.rows("user")).length === 1, "one user");
});

scenario("social", "profile is updated on sign-in when configured", async (t) => {
	await social(t, t.browser(), "discord");
	t.world.idp.claims.name = "Changed Name";
	const browser = t.browser();
	await social(t, browser, "discord");
	t.check(t.data(await browser.client.getSession()).user.name === "Changed Name", "updated");
});

scenario("social", "authorization request options", async (t) => {
	const browser = t.browser();
	for (const json of [
		{ provider: "google" },
		{ provider: "google", disableRedirect: true },
		{ provider: "google", scopes: ["https://www.googleapis.com/auth/calendar", "extra"], loginHint: "ada@example.com" },
		{ provider: "github", additionalParams: { prompt: "consent", state: "mine", client_id: "mine" } },
		{ provider: "github", additionalData: { invite: "abc", state: "x", callbackURL: "https://evil.example.net" } },
		{ provider: "github", requestSignUp: true },
		{ provider: "unknown" },
		{ provider: "" },
		{},
		{ provider: "google", scopes: "email" },
		{ provider: "google", callbackURL: "https://evil.example.net" },
		{ provider: "google", errorCallbackURL: "https://evil.example.net" },
		{ provider: "google", newUserCallbackURL: "https://evil.example.net" },
		{ provider: "google", idToken: {} },
	]) {
		await browser.request("/sign-in/social", { json, label: `sign-in ${JSON.stringify(json)}` });
	}
	t.observe("states", (await t.db.rows("verification")).map((row) => ({ ...JSON.parse(row.value), oauthState: undefined, codeVerifier: undefined, expiresAt: undefined, idTokenNonce: undefined })).sort((a, b) => (JSON.stringify(a) < JSON.stringify(b) ? -1 : 1)));
});

scenario("social", "failed callbacks", async (t) => {
	const start = async (browser = t.browser(), provider = "google") => ({ browser, url: t.data(await browser.client.signIn.social({ provider, callbackURL: "/dashboard", errorCallbackURL: "/failed?from=google" })).url as string });
	{
		const { browser, url } = await start();
		await browser.open(t.world.idp.deny(url, "access_denied", "The user said no"));
	}
	{
		const { browser, url } = await start();
		const callback = t.world.idp.approve(url);
		t.status(await t.browser().open(callback), 302); // A browser that did not start.
		await browser.open(callback);
	}
	{
		const { browser, url } = await start();
		const callback = t.world.idp.approve(url);
		t.check((await browser.open(callback)).location === "/dashboard", "works once");
		await browser.open(callback);
	}
	for (const [label, change] of Object.entries<(url: URL) => void>({
		"wrong code": (u) => u.searchParams.set("code", "nope"),
		"no code": (u) => u.searchParams.delete("code"),
		"wrong state": (u) => u.searchParams.set("state", "nope"),
		"no state": (u) => u.searchParams.delete("state"),
		"other provider": (u) => void (u.pathname = "/api/auth/callback/github"),
		"unknown provider": (u) => void (u.pathname = "/api/auth/callback/unknown"),
		"wrong issuer": (u) => u.searchParams.set("iss", "https://evil.example.net"),
		"right issuer": (u) => u.searchParams.set("iss", "https://accounts.google.com"),
	})) {
		const { browser, url } = await start();
		const callback = new URL(t.world.idp.approve(url));
		change(callback);
		await browser.open(callback.toString(), { label: `callback: ${label}` });
	}
	{
		const { browser, url } = await start();
		const callback = t.world.idp.approve(url);
		t.world.idp.fail.set("token", { status: 500, body: { error: "server_error" } });
		await browser.open(callback, { label: "callback: token endpoint fails" });
		t.world.idp.fail.clear();
	}
	{
		const { browser, url } = await start(t.browser(), "github");
		const callback = t.world.idp.approve(url);
		t.world.idp.fail.set("userinfo", { status: 503, body: {} });
		await browser.open(callback, { label: "callback: profile fails" });
		t.world.idp.fail.clear();
	}
	{
		const { browser, url } = await start();
		const callback = t.world.idp.approve(url);
		await t.advance("11m");
		await browser.open(callback, { label: "callback: expired state" });
	}
	await t.browser().open("/callback/google");
	await t.browser().open("/callback/google?error=access_denied");
	await t.browser().open("/callback/google?code=a&code=b&state=c");
});

scenario("social", "callback by form post", async (t) => {
	const browser = t.browser();
	const { url } = t.data(await browser.client.signIn.social({ provider: "google", callbackURL: "/dashboard" }));
	const callback = new URL(t.world.idp.approve(url));
	const reply = t.status(await browser.request(callback.origin + callback.pathname, { form: Object.fromEntries(callback.searchParams), headers: { origin: "https://accounts.google.com", "sec-fetch-site": "cross-site", cookie: null } }), 302);
	t.check((await browser.open(reply.location!)).location === "/dashboard", "continues as GET");
	await browser.request("/callback/google", { json: { code: "x" } });
	await browser.request("/callback/google", { method: "POST" });
});

scenario("social", "missing and unverified emails", async (t) => {
	const browser = t.browser();
	t.world.idp.claims.email = undefined as any;
	await social(t, browser, "google");
	t.world.idp.claims.email = "github.user@example.com";
	t.world.idp.claims.email_verified = false;
	await social(t, browser, "github");
	t.data(await browser.client.getSession());
	t.world.idp.claims = { ...t.world.idp.claims, sub: "2", email: "Mixed.Case@Example.com", email_verified: true, name: undefined, picture: undefined };
	const other = t.browser();
	await social(t, other, "google");
	t.data(await other.client.getSession());
});

scenario("social", "implicit linking by email", async (t) => {
	const owner = t.browser();
	await t.signUp(owner, "idp.user@example.com");
	const browser = t.browser();
	await social(t, browser, "github"); // Not trusted, local email not verified.
	await social(t, browser, "google"); // Trusted.
	await t.db.update("user", { emailVerified: true }, { email: "idp.user@example.com" });
	await social(t, browser, "github");
	await social(t, browser, "google");
	const accounts = t.data(await browser.client.listAccounts());
	t.check(accounts.length >= 2, "accounts are linked");
});

scenario("social", "account endpoints", async (t) => {
	const browser = t.browser();
	await social(t, browser, "google");
	const [account] = t.data(await browser.client.listAccounts());
	t.data(await browser.client.getAccessToken({ accountId: account.id }));
	await t.advance("2h");
	const refreshed = t.data(await browser.client.getAccessToken({ accountId: account.id }));
	t.check(refreshed.accessToken !== "access-token-2", "an expired token is refreshed");
	t.data(await browser.client.refreshToken({ accountId: account.id }));
	t.data(await browser.client.accountInfo({ query: { accountId: account.id } }));
	t.world.idp.fail.set("token", { status: 400, body: { error: "invalid_grant" } });
	await browser.client.refreshToken({ accountId: account.id });
	await t.advance("2h");
	await browser.client.getAccessToken({ accountId: account.id });
	t.world.idp.fail.clear();
	for (const path of ["/get-access-token", "/refresh-token"]) {
		for (const json of [{}, { accountId: "unknown" }, { accountId: account.id, userId: "other" }, { accountId: account.id, extra: 1 }, { useAccountCookie: true }, { providerId: "google" }]) await browser.request(path, { json, label: `${path} ${Object.keys(json)}` });
		await t.browser().request(path, { json: { accountId: account.id } });
	}
	await browser.request("/account-info");
	await browser.request("/account-info?accountId=unknown");
	await t.browser().request("/account-info?accountId=x");
	await t.browser().request("/list-accounts");
	const other = t.browser();
	await t.signUp(other);
	await other.request("/get-access-token", { json: { accountId: account.id }, label: "another user's account" });
	t.data(await other.client.listAccounts());
	const [credential] = await other.client.listAccounts().then((r: any) => r.data);
	await other.request("/get-access-token", { json: { accountId: credential.id }, label: "credential account" });
});

scenario("social", "unlink", async (t) => {
	const browser = t.browser();
	await social(t, browser, "google");
	const [google] = t.data(await browser.client.listAccounts());
	t.error(await browser.client.unlinkAccount({ accountId: google.id }), "FAILED_TO_UNLINK_LAST_ACCOUNT");
	const link = t.data(await browser.client.linkSocial({ provider: "github", callbackURL: "/settings" }));
	t.check((await browser.open(t.world.idp.approve(link.url))).location === "/settings", "linked");
	t.error(await browser.client.unlinkAccount({ accountId: "unknown" }));
	t.data(await browser.client.unlinkAccount({ accountId: google.id }));
	t.data(await browser.client.listAccounts());
	await t.advance("25h");
	const [github] = t.data(await browser.client.listAccounts());
	t.error(await browser.client.unlinkAccount({ accountId: github.id }), "SESSION_NOT_FRESH");
});

scenario("social", "link while signed in", async (t) => {
	const browser = t.browser();
	await t.signUp(browser, "idp.user@example.com");
	const start = async (provider: string, target = browser) => t.data(await target.client.linkSocial({ provider, callbackURL: "/settings", errorCallbackURL: "/failed" })).url as string;
	await browser.open(t.world.idp.approve(await start("google")));
	await browser.open(t.world.idp.approve(await start("google"))); // Again.
	t.world.idp.claims.email = "somebody.else@example.com";
	t.world.idp.claims.sub = "other-subject";
	await browser.open(t.world.idp.approve(await start("google")));
	const other = t.browser();
	await t.signUp(other, "bob@example.com");
	t.world.idp.claims.email = "bob@example.com";
	t.world.idp.claims.sub = "idp-user-1";
	await other.open(t.world.idp.approve(await start("google", other))); // Belongs to the first user.
	// The user signs out, or another one signs in, before the callback.
	const url = await start("github");
	t.data(await browser.client.signOut());
	await browser.open(t.world.idp.approve(url));
	await t.browser().request("/link-social", { json: { provider: "google" } });
	await other.request("/link-social", { json: { provider: "unknown" } });
	t.data(await other.client.listAccounts());
});

scenario("social", "sign in with an id token", async (t) => {
	const browser = t.browser();
	const idp = t.world.idp;
	const token = (claims: Record<string, unknown> = {}, audience = "google-id", issuer = "https://accounts.google.com") => idp.idToken(audience, { ...idp.claims, ...claims }, issuer);
	const result = t.data(await browser.client.signIn.social({ provider: "google", idToken: { token: await token(), accessToken: "native-access", refreshToken: "native-refresh", expiresAt: 4102444800 } }));
	t.check(result.token && result.redirect === false, "a session without a redirect");
	t.data(await browser.client.getSession());
	const attempt = async (label: string, idToken: Record<string, unknown>, provider = "google") => t.browser().request("/sign-in/social", { json: { provider, idToken }, label: `id token: ${label}` });
	await attempt("other audience", { token: await token({}, "other-id") });
	await attempt("other issuer", { token: await token({}, "google-id", "https://evil.example.net") });
	await attempt("expired", { token: await token({ iat: Math.floor(t.now() / 1000) - 7200, exp: Math.floor(t.now() / 1000) - 3600 }) });
	await attempt("nonce matches", { token: await token({ nonce: "n1" }), nonce: "n1" });
	await attempt("nonce differs", { token: await token({ nonce: "n1" }), nonce: "n2" });
	await attempt("nonce missing in token", { token: await token(), nonce: "n1" });
	await attempt("nonce not sent", { token: await token({ nonce: "n1" }) });
	await attempt("garbage", { token: "garbage" });
	const valid = await token();
	await attempt("bad signature", { token: `${valid.slice(0, -8)}AAAAAAAA` });
	await attempt("not signed", { token: `${Buffer.from('{"alg":"none"}').toString("base64url")}.${valid.split(".")[1]}.` });
	await attempt("unsupported provider", { token: valid }, "github");
	await attempt("no email", { token: await token({ email: undefined, sub: "x" }) });
	const linker = t.browser();
	await t.signUp(linker, "carol@example.com");
	await linker.request("/link-social", { json: { provider: "google", idToken: { token: await token({ sub: "carol", email: "carol@example.com" }) } }, label: "link with id token" });
	await linker.request("/link-social", { json: { provider: "google", idToken: { token: await token({ sub: "carol", email: "carol@example.com" }) } }, label: "link again" });
	await linker.request("/link-social", { json: { provider: "google", idToken: { token: await token({ sub: "dave", email: "dave@example.com" }) } }, label: "link another email" });
	await linker.request("/link-social", { json: { provider: "google", idToken: { token: await token() } }, label: "link a taken account" });
	await linker.request("/link-social", { json: { provider: "google", idToken: { token: "garbage" } }, label: "link garbage" });
	t.data(await linker.client.listAccounts());
});

scenario("social-nonce", "id token with an issued nonce", async (t) => {
	const issue = async (provider: string, label?: string) => t.browser().request("/id-token/nonce", { json: { provider }, label });
	const nonceFor = async (provider = "google"): Promise<string> => t.status(await issue(provider), 200).body.nonce;
	const token = (claims: Record<string, unknown> = {}) => t.world.idp.idToken("google-id", { ...t.world.idp.claims, ...claims }, "https://accounts.google.com");
	const signIn = async (idToken: Record<string, unknown>, label: string, provider = "google") => t.browser().request("/sign-in/social", { json: { provider, idToken }, label });

	const nonce = await nonceFor();
	t.check(/^[a-zA-Z0-9]{32}$/.test(nonce), `the form of the nonce, got ${nonce}`);
	const first = { token: await token({ nonce }), nonce };
	t.status(await signIn(first, "issued nonce"), 200);
	t.status(await signIn(first, "nonce used twice"), 400);
	await signIn({ token: await token() }, "no nonce");
	await signIn({ token: await token({ nonce: "" }), nonce: "" }, "empty nonce");
	await signIn({ token: await token({ nonce: "n1" }), nonce: "n1" }, "malformed nonce");
	const unknown = "a".repeat(32);
	await signIn({ token: await token({ nonce: unknown }), nonce: unknown }, "unknown nonce");
	const foreign = await nonceFor("apple");
	await signIn({ token: await token({ nonce: foreign }), nonce: foreign }, "nonce for another provider");

	// An attempt that fails uses the nonce up.
	const spent = await nonceFor();
	t.status(await signIn({ token: await token({ nonce: "other" }), nonce: spent }, "token for another nonce"), 401);
	t.status(await signIn({ token: await token({ nonce: spent }), nonce: spent }, "after a failed attempt"), 400);
	const old = await nonceFor();
	await t.advance("6m");
	const late = await token({ nonce: old });
	t.status(await signIn({ token: late, nonce: old }, "expired nonce"), 400);

	const linker = t.browser();
	await t.signUp(linker, "carol@example.com");
	const link = async (idToken: Record<string, unknown>, label: string) => linker.request("/link-social", { json: { provider: "google", idToken }, label });
	const carol = { sub: "carol", email: "carol@example.com" };
	await link({ token: await token(carol) }, "link without a nonce");
	const linking = await nonceFor();
	const linked = { token: await token({ ...carol, nonce: linking }), nonce: linking };
	t.status(await link(linked, "link"), 200);
	await link(linked, "link again");
	t.data(await linker.client.listAccounts());

	await issue("facebook", "provider without the option");
	await issue("github", "provider that is not configured");
	await issue("nobody", "provider that does not exist");
	await t.browser().request("/id-token/nonce", { json: {}, label: "no provider" });
	await signIn({ token: "opaque", nonce: "n1" }, "opaque token with a nonce", "facebook");
	t.observe("nonces that are left", (await t.db.rows("verification")).map((row) => row.value).sort());
});

scenario("social", "account info and delete user", async (t) => {
	const browser = t.browser();
	await social(t, browser, "github");
	const [account] = t.data(await browser.client.listAccounts());
	t.data(await browser.client.accountInfo({ query: { accountId: account.id } }));
	t.data(await browser.client.deleteUser({}));
	t.check((await t.db.rows("account")).length === 0, "accounts are gone");
});

scenario("social-linking", "different emails, encryption, unlinking everything", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const { url } = t.data(await browser.client.linkSocial({ provider: "github", callbackURL: "/settings" }));
	t.check((await browser.open(t.world.idp.approve(url))).location === "/settings", "another email is fine");
	const row = await t.db.row("account", { providerId: "github" });
	t.check(row.accessToken && !row.accessToken.includes("access-token"), "tokens are encrypted");
	t.data(await browser.client.getSession());
	const accounts = t.data(await browser.client.listAccounts());
	const github = accounts.find((a: any) => a.providerId === "github");
	t.data(await browser.client.getAccessToken({ accountId: github.id }));
	t.data(await browser.client.refreshToken({ accountId: github.id }));
	for (const account of accounts) t.data(await browser.client.unlinkAccount({ accountId: account.id }));
	t.check(t.data(await browser.client.listAccounts()).length === 0, "everything is unlinked");
});

scenario("social-linking", "tokens are kept on sign-in", async (t) => {
	await social(t, t.browser(), "github");
	await social(t, t.browser(), "github");
	await social(t, t.browser(), "google");
});

scenario("social-cookie-state", "state and account live in cookies", async (t) => {
	const browser = t.browser();
	const { url } = t.data(await browser.client.signIn.social({ provider: "google", callbackURL: "/dashboard" }));
	t.check((await t.db.rows("verification")).length === 0, "nothing is stored");
	t.check((await browser.open(t.world.idp.approve(url))).location === "/dashboard", "signed in");
	t.check(browser.cookie("better-auth.account_data"), "an account cookie");
	t.data(await browser.client.listAccounts());
	await browser.request("/get-access-token", { json: { useAccountCookie: true } });
	await browser.request("/refresh-token", { json: { useAccountCookie: true } });
	await browser.request("/account-info?useAccountCookie=true");
	await browser.request("/get-access-token", { json: { useAccountCookie: false } });
	const other = t.browser();
	const second = t.data(await other.client.signIn.social({ provider: "google", callbackURL: "/dashboard" })).url;
	const callback = t.world.idp.approve(second);
	await t.browser().open(callback);
	other.setCookie("better-auth.oauth_state", "garbage");
	await other.open(callback);
	t.data(await browser.client.signOut());
});

scenario("restricted", "social sign-up is off", async (t) => {
	for (const provider of ["google", "github"]) await social(t, t.browser(), provider, { callbackURL: "/x", errorCallbackURL: undefined });
	const browser = t.browser();
	await social(t, browser, "github", { requestSignUp: true, errorCallbackURL: undefined });
	const session = t.data(await browser.client.getSession());
	t.check(session?.user, "an explicit request signs up");
	await social(t, t.browser(), "google", { errorCallbackURL: undefined });
	await browser.request("/link-social", { json: { provider: "google", callbackURL: "/x" } });
});

for (const provider of Object.keys(networks)) {
	scenario("social-providers", provider, async (t) => {
		const browser = t.browser();
		const { url } = t.data(await browser.client.signIn.social({ provider, callbackURL: "/dashboard", errorCallbackURL: "/failed", scopes: ["extra.scope"], loginHint: "hint@example.com" }));
		t.observe("authorization URL", url);
		const extra: Record<string, string> = provider === "apple" ? { user: JSON.stringify({ name: { firstName: "Apple", lastName: "User" }, email: "idp.user@example.com" }) } : provider === "vk" ? { device_id: "device" } : {};
		const reply = await browser.open(t.world.idp.approve(url, extra));
		t.check(reply.location === "/dashboard", `sign-in succeeds, got ${reply.location}`);
		t.check(t.data(await browser.client.getSession()), "a session");
		const [account] = t.data(await browser.client.listAccounts());
		await browser.request("/refresh-token", { json: { accountId: account.id } });
		await browser.request("/account-info", { query: { accountId: account.id } });
	});
}

scenario("stateless", "sign in without a database", async (t) => {
	const browser = t.browser();
	t.check((await social(t, browser, "google")).location === "/dashboard", "signed in");
	const session = t.data(await browser.client.getSession());
	t.check(session.user.email === "idp.user@example.com", "the session comes from the cookie");
	await browser.request("/list-accounts");
	await browser.request("/list-sessions");
	await browser.request("/update-user", { json: { name: "New Name" } });
	t.data(await browser.client.getSession());
	await browser.request("/get-access-token", { json: { useAccountCookie: true } });
	await browser.request("/sign-up/email", { json: { email: "ada@example.com", password, name: "Ada" } });
	await t.advance("6d");
	t.data(await browser.client.getSession());
	await t.advance("8d");
	await browser.request("/get-session");
	t.data(await browser.client.signOut());
	t.check(t.data(await browser.client.getSession()) === null, "signed out");
});
