// Steps that scenarios of several files share.
import type { Browser, Reply } from "./browser.ts";
import type { Context } from "./scenario.ts";

/** Approves or denies the code of a device on the pages of the OAuth provider, as
 * a user who is signed in. */
export async function decideDevice(t: Context, browser: Browser, userCode: string, accept = true): Promise<string> {
	const start = t.status(await browser.open(`/oauth2/authorize?user_code=${userCode}`), 302);
	t.check(start.location?.includes("/consent?"), `the consent page, got ${start.location}`);
	const reply = t.status(await browser.request("/oauth2/consent", { json: { accept, oauth_query: new URL(start.location!, t.baseURL).search.slice(1) } }), 200);
	t.check(reply.body.url.includes(`status=${accept ? "approved" : "denied"}`), `the page of the device, got ${reply.body.url}`);
	return reply.body.url;
}

/** Signs in with a credential of Google One Tap for a nonce of the server. */
export async function oneTap(t: Context, browser: Browser, claims: Record<string, unknown> = {}, { audience = "google-id", label, json }: { audience?: string; label?: string; json?: Record<string, unknown> } = {}): Promise<Reply> {
	const { nonce } = t.status(await browser.request("/one-tap/nonce", { method: "POST", label: label && `nonce: ${label}` }), 200).body;
	const idToken = await t.world.idp.idToken(audience, { ...t.world.idp.claims, nonce, ...claims }, "https://accounts.google.com");
	return browser.request("/one-tap/callback", { json: { idToken, nonce, ...json }, label });
}
