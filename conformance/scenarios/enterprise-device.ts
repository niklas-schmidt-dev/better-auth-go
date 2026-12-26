import type { Browser } from "../src/browser.ts";
import { decideDevice } from "../src/flows.ts";
import { type Context, scenario } from "../src/scenario.ts";

const grant = "urn:ietf:params:oauth:grant-type:device_code";
const machine = { origin: null, "sec-fetch-site": null, "sec-fetch-mode": null, "sec-fetch-dest": null };
const basic = (client: any, secret = client.client_secret) => ({ ...machine, authorization: `Basic ${Buffer.from(`${client.client_id}:${secret}`).toString("base64")}` });

async function tv(t: Context, admin: Browser, body: Record<string, unknown> = {}): Promise<any> {
	return t.status(await t.call("adminCreateOAuthClient", { headers: admin.session, body: { client_name: "TV", token_endpoint_auth_method: "none", grant_types: [grant], scope: "openid profile", application_type: "native", ...body } }), 201).body;
}

async function approved(t: Context, device: Browser, phone: Browser, form: Record<string, string>, headers: Record<string, string | null> = machine): Promise<string> {
	const started = t.status(await device.request("/device/code", { form, headers }), 200).body;
	await phone.request("/device", { query: { user_code: started.user_code } });
	await decideDevice(t, phone, started.user_code);
	return started.device_code;
}

scenario("oauth-device", "requests for codes", async (t) => {
	const admin = t.browser();
	await t.signUp(admin);
	const device = t.browser();
	const open = await tv(t, admin);
	const inHeader = await tv(t, admin, { token_endpoint_auth_method: "client_secret_basic" });
	const inForm = await tv(t, admin, { token_endpoint_auth_method: "client_secret_post" });
	const other = await tv(t, admin, { grant_types: ["authorization_code"], redirect_uris: ["https://client.example.com/callback"], application_type: "web" });
	const send = (label: string, form: Record<string, string> | [string, string][], headers: Record<string, string | null> = machine) => device.request("/device/code", { form: form as any, headers, label });
	await send("header", { scope: "openid" }, basic(inHeader));
	await send("header with an empty client_id", { client_id: "", scope: "openid" }, basic(inHeader));
	await send("header with the same client_id", { client_id: inHeader.client_id, scope: "openid" }, basic(inHeader));
	await send("header of another client", { client_id: open.client_id }, basic(inHeader));
	await send("header and an unknown client", { client_id: "unknown" }, basic(inHeader));
	await send("wrong secret in the header", { scope: "openid" }, basic(inHeader, "wrong"));
	await send("header and secret", { client_id: inHeader.client_id, client_secret: inHeader.client_secret }, basic(inHeader));
	await send("other scheme", { client_id: open.client_id }, { ...machine, authorization: "Bearer token" });
	await send("form", { client_id: inForm.client_id, client_secret: inForm.client_secret, scope: "openid" });
	await send("wrong secret in the form", { client_id: inForm.client_id, client_secret: "wrong" });
	await send("confidential client without a secret", { client_id: inForm.client_id });
	await send("no client", { scope: "openid" });
	await send("nothing", {});
	await send("client without the grant", { client_id: other.client_id });
	await send("scope of others", { client_id: open.client_id, scope: "openid email" });
	await send("spaces in the scope", { client_id: open.client_id, scope: "  openid   profile " });
	await send("resource that does not exist", { client_id: open.client_id, resource: "https://api.example.com" });
	await send("malformed resource", { client_id: open.client_id, resource: "/api" });
	await send("empty resource", { client_id: open.client_id, resource: "" });
	for (const json of [{ client_id: open.client_id }, { client_id: open.client_id, resource: [] }, { client_id: open.client_id, resource: 5 }, { client_id: 42 }, { client_id: 42, resource: "/api" }, { client_id: open.client_id, scope: ["openid"] }, {}]) {
		await device.request("/device/code", { json, headers: machine, label: JSON.stringify(json).replace(open.client_id, "ID") });
	}
});

scenario("oauth-device", "polls and their refusals", async (t) => {
	const admin = t.browser();
	await t.signUp(admin);
	const phone = t.browser();
	await t.signUp(phone, "bob@example.com");
	const device = t.browser();
	const open = await tv(t, admin);
	const another = await tv(t, admin, { scope: "openid" });
	const secret = await tv(t, admin, { token_endpoint_auth_method: "client_secret_basic" });
	const poll = (label: string, form: Record<string, string>, headers: Record<string, string | null> = machine) => device.request("/oauth2/token", { form: { grant_type: grant, ...form }, headers, label });
	const code = await approved(t, device, phone, { client_id: open.client_id, scope: "openid profile" });
	await poll("no code", { client_id: open.client_id });
	await poll("no client", { device_code: code });
	await poll("unknown client", { client_id: "unknown", device_code: code });
	await poll("unknown code", { client_id: open.client_id, device_code: "unknown" });
	await poll("client with fewer scopes", { client_id: another.client_id, device_code: code });
	await poll("confidential client", { device_code: code }, basic(secret));
	await poll("wrong secret", { device_code: code }, basic(secret, "wrong"));
	await poll("resource that was not approved", { client_id: open.client_id, device_code: code, resource: "https://api.example.com" });
	await device.request("/device/token", { json: { grant_type: grant, device_code: code, client_id: open.client_id }, headers: machine, label: "as a session" });
	await t.advance("3s");
	const tokens = t.status(await poll("approved", { client_id: open.client_id, device_code: code }), 200).body;
	await device.request("/oauth2/userinfo", { headers: { ...machine, authorization: `Bearer ${tokens.access_token}` } });
	await poll("used", { client_id: open.client_id, device_code: code });

	const denied = t.status(await device.request("/device/code", { form: { client_id: open.client_id, scope: "openid" }, headers: machine }), 200).body;
	await poll("pending", { client_id: open.client_id, device_code: denied.device_code });
	await poll("too fast", { client_id: open.client_id, device_code: denied.device_code });
	await phone.request("/device", { query: { user_code: denied.user_code } });
	await phone.request("/device/approve", { json: { userCode: denied.user_code }, label: "approve without consent" });
	await decideDevice(t, phone, denied.user_code, false);
	await t.advance("3s");
	await poll("denied", { client_id: open.client_id, device_code: denied.device_code });
	const late = await approved(t, device, phone, { client_id: open.client_id });
	await t.advance("31m");
	await poll("expired", { client_id: open.client_id, device_code: late });
	t.observe("codes", await t.db.rows("deviceCode"));
});
