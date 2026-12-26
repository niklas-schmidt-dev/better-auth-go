import { password, scenario } from "../src/scenario.ts";

scenario("basic", "ok and error page", async (t) => {
	const browser = t.browser();
	t.status(await browser.request("/ok"), 200);
	await browser.open("/error");
	await browser.open("/error?error=access_denied");
	await browser.open("/error?error=access_denied&error_description=The+user+said+no");
	await browser.open("/error?error=%3Cscript%3Ealert(1)%3C%2Fscript%3E&error_description=%3Cimg%20src%3Dx%3E");
	await browser.open("/error?error=state_not_found");
	await browser.open("/error?error=a%20b&error=c");
});

scenario("restricted", "error page", async (t) => {
	const browser = t.browser();
	for (const query of ["", "?error=access_denied", "?error=access_denied&error_description=The+user+said+no", "?error=%3Cscript%3Ealert(1)%3C%2Fscript%3E&error_description=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E", "?error=a%20b", "?error=signup_disabled"]) await browser.open(`/error${query}`, { label: `GET /error${query}` });
});

scenario("basic", "unknown routes and methods", async (t) => {
	const browser = t.browser();
	for (const [method, path] of [
		["GET", "/"],
		["GET", ""],
		["GET", "/nope"],
		["POST", "/nope"],
		["GET", "/ok/"],
		["GET", "/OK"],
		["POST", "/ok"],
		["HEAD", "/ok"],
		["OPTIONS", "/ok"],
		["GET", "/sign-in/email"],
		["GET", "/sign-in"],
		["PUT", "/sign-in/email"],
		["DELETE", "/sign-in/email"],
		["PATCH", "/get-session"],
		["POST", "/get-session"],
		["GET", "/get-session/"],
		["GET", "//ok"],
		["GET", "/ok//"],
		["GET", "/./ok"],
		["GET", "/x/../ok"],
		["GET", "/%6fk"],
		["GET", "/ok%2f"],
		["GET", "/ok;x=1"],
		["GET", "/reset-password/"],
		["GET", "/reset-password/a/b"],
		["GET", "/callback"],
		["GET", "/setPassword"],
	] as const) {
		await browser.request(browser.origin + t.basePath + path, { method, label: `${method} ${path || "(base path)"}` });
	}
	for (const path of ["/", "/api", "/api/authx/ok", "/api/auth2/ok", "/other", "/api/AUTH/ok"]) await browser.root(path);
});

scenario("basic", "media types and malformed bodies", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const valid = JSON.stringify({ email: "ada@example.com", password });
	const send = (label: string, body: string | undefined, contentType: string | null, path = "/sign-in/email") => browser.request(path, { method: "POST", body, headers: { "content-type": contentType }, label });
	await send("text/plain", valid, "text/plain");
	await send("no content type", valid, null);
	await send("charset", valid, "application/json; charset=utf-8");
	await send("upper case", valid, "Application/JSON");
	await send("json suffix", valid, "application/vnd.api+json");
	await send("multipart", "--x--", "multipart/form-data; boundary=x");
	await send("xml", "<x/>", "application/xml");
	await send("prefix of json", valid, "application/jsonp");
	await send("empty body", undefined, "application/json");
	await send("no body at all", undefined, null);
	await send("malformed", "{", "application/json");
	await send("trailing data", `${valid} {}`, "application/json");
	await send("byte order mark", `\ufeff${valid}`, "application/json");
	await send("duplicate members", `{"email":"x@example.com","email":"ada@example.com","password":"${password}"}`, "application/json");
	await send("null", "null", "application/json");
	await send("number", "5", "application/json");
	await send("array", "[1]", "application/json");
	await send("form for a json endpoint", "name=Ada", "application/x-www-form-urlencoded", "/update-user");
	await send("text for a json endpoint", '{"name":"Ada"}', "text/plain", "/update-user");
	await send("prototype members", `{"email":"ada@example.com","password":"${password}","__proto__":{"rememberMe":false},"constructor":1}`, "application/json");
});

scenario("basic", "origin and csrf", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const update = (headers: Record<string, string | null>, label: string) => browser.request("/update-user", { json: { name: "Ada" }, headers, label });
	t.status(await update({ origin: "https://evil.example.net" }, "foreign origin"), 403);
	t.status(await update({ origin: null }, "no origin"), 403);
	t.status(await update({ origin: "https://app.example.com" }, "trusted origin"), 200);
	t.status(await update({ origin: "https://pr-7.preview.example.com" }, "wildcard"), 200);
	await update({ origin: "https://a.b.preview.example.com" }, "two labels for a wildcard");
	await update({ origin: "https://preview.example.com" }, "no label for a wildcard");
	await update({ origin: "https://preview.example.com.evil.net" }, "suffix attack");
	await update({ origin: "https://evilapp.example.com" }, "prefix attack");
	await update({ origin: "http://app.example.com" }, "another scheme");
	await update({ origin: "https://app.example.com:8443" }, "another port");
	await update({ origin: "myapp://" }, "custom scheme");
	await update({ origin: "myapp://host" }, "custom scheme with host");
	await update({ origin: null, referer: "https://app.example.com/page" }, "trusted referer");
	await update({ origin: null, referer: "https://evil.example.net/page" }, "foreign referer");
	await update({ origin: "null" }, "null origin, same-origin metadata");
	await update({ origin: "null", "sec-fetch-site": "cross-site" }, "null origin, cross-site metadata");
	await update({ origin: "null", "sec-fetch-site": null }, "null origin, no metadata");
	await update({ origin: "HTTP://LOCALHOST:3000" }, "upper case");
	await update({ origin: "not a url" }, "garbage");
	const anonymous = t.browser();
	await anonymous.request("/sign-in/email", { json: { email: "ada@example.com", password }, headers: { origin: "https://evil.example.net", "sec-fetch-site": "cross-site", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty" }, label: "cross-site fetch without cookies" });
	await anonymous.request("/sign-in/email", { json: { email: "ada@example.com", password }, headers: { origin: "https://evil.example.net", "sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document" }, label: "cross-site navigation without cookies" });
	await anonymous.request("/sign-in/email", { json: { email: "ada@example.com", password }, headers: { origin: null, "sec-fetch-site": null, "sec-fetch-mode": null, "sec-fetch-dest": null }, label: "no browser at all" });
});

scenario("basic", "callback URLs", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	for (const callbackURL of [
		"/",
		"/path?x=1#hash",
		"path",
		"//evil.example.net",
		"/\\evil.example.net",
		"/\\/evil.example.net",
		"/%2fevil.example.net",
		"/%5cevil.example.net",
		"/ok/../../x",
		"https://app.example.com",
		"https://app.example.com/a?b=c#d",
		"https://app.example.com.evil.net/",
		"https://app.example.com@evil.net/",
		"https://evil.net/https://app.example.com",
		"HTTPS://APP.EXAMPLE.COM/x",
		"http://localhost:3000/inside",
		"http://localhost:3001/outside",
		"myapp://callback",
		"myapp://",
		"otherapp://callback",
		"javascript:alert(1)",
		"data:text/html,x",
		"",
		" /space",
		"/line\nbreak",
		["/array"],
		{ a: 1 },
		7,
	]) {
		await browser.request("/sign-in/email", { json: { email: "ada@example.com", password, callbackURL }, label: `callbackURL ${JSON.stringify(callbackURL)}` });
	}
	for (const name of ["redirectTo", "errorCallbackURL", "newUserCallbackURL"]) {
		await browser.request("/sign-in/email", { json: { email: "ada@example.com", password, [name]: "https://evil.example.net" }, label: `${name} foreign` });
		await browser.request("/sign-in/email", { json: { email: "ada@example.com", password, [name]: { x: 1 } }, label: `${name} object` });
	}
	await browser.request("/update-user?callbackURL=https%3A%2F%2Fevil.example.net", { json: { name: "Ada" } });
	await browser.request("/update-user?callbackURL=/a&callbackURL=/b", { json: { name: "Ada" } });
});

scenario("basic", "tampered cookies", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const name = "better-auth.session_token";
	const value = browser.cookie(name)!;
	const [token, signature] = decodeURIComponent(value).split(".") as [string, string];
	const variants: [string, string][] = [
		["unsigned", token],
		["empty signature", `${token}.`],
		["other token", `${"a".repeat(32)}.${signature}`],
		["short signature", encodeURIComponent(`${token}.${signature.slice(0, -4)}`)],
		["changed signature", encodeURIComponent(`${token}.${signature[0] === "A" ? "B" : "A"}${signature.slice(1)}`)],
		["not encoded", `${token}.${signature}`],
		["quoted", `"${value}"`],
		["empty", ""],
		["bad escape", "%zz"],
	];
	for (const [label, cookie] of variants) await t.browser().request("/get-session", { headers: { cookie: `${name}=${cookie}` }, label: `cookie: ${label}` });
	const headers: [string, string][] = [
		["spaces", `  a=b ;  ${name}=${value}  ; c=d`],
		["twice, valid first", `${name}=${value}; ${name}=x`],
		["twice, valid last", `${name}=x; ${name}=${value}`],
		["no space", `a=b;${name}=${value}`],
		["secure prefix", `__Secure-${name}=${value}`],
	];
	for (const [label, cookie] of headers) await t.browser().request("/get-session", { headers: { cookie }, label: `header: ${label}` });
});

scenario("basic", "address and user agent", async (t) => {
	for (const [label, headers] of Object.entries<Record<string, string | null>>({
		"no address": { "x-forwarded-for": null },
		"two hops": { "x-forwarded-for": "203.0.113.7, 198.51.100.1" },
		garbage: { "x-forwarded-for": "unknown" },
		ipv6: { "x-forwarded-for": "2001:DB8:1:2:3:4:5:6" },
		mapped: { "x-forwarded-for": "::ffff:203.0.113.9" },
		"with port": { "x-forwarded-for": "203.0.113.7:1234" },
		"no agent": { "user-agent": null },
		"long agent": { "user-agent": `Mozilla/5.0 ${"x".repeat(600)}` },
	})) {
		await t.browser().request("/sign-up/email", { json: { email: `${label.replace(/\W/g, "-")}@example.com`, password, name: label }, headers, label });
	}
	t.observe("addresses", (await t.db.rows("session")).map((s) => [s.ipAddress, s.userAgent]).sort());
});

scenario("paths", "custom base path and trailing slashes", async (t) => {
	const browser = t.browser();
	t.status(await browser.request("/ok"), 200);
	t.status(await browser.request("/ok/"), 200);
	await browser.request("/ok//");
	t.status(await browser.root("/api/auth/ok"), 404);
	await t.signUp(browser);
	t.status(await browser.request("/get-session/"), 200);
	t.status(await browser.request("/sign-out", { method: "POST" }), 404);
	t.status(await browser.request("/sign-out/", { method: "POST" }), 404);
	await browser.request("/callback/google?error=denied");
	await browser.open("/error?error=x");
});

scenario("dynamic-base-url", "host decides the base URL", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	for (const [label, headers] of Object.entries<Record<string, string | null>>({
		default: {},
		tenant: { host: "acme.tenants.example.com", origin: "https://acme.tenants.example.com", "x-forwarded-proto": "https" },
		"forwarded host": { "x-forwarded-host": "beta.tenants.example.com", "x-forwarded-proto": "https", origin: "https://beta.tenants.example.com" },
		"unknown host": { host: "evil.example.net", origin: "https://evil.example.net" },
		"unknown forwarded host": { "x-forwarded-host": "evil.example.net" },
		"bad protocol": { host: "acme.tenants.example.com", "x-forwarded-proto": "javascript", origin: "https://acme.tenants.example.com" },
	})) {
		const other = t.browser();
		await other.request("/sign-in/email", { json: { email: "ada@example.com", password }, headers, label: `sign in, ${label}` });
		await other.request("/request-password-reset", { json: { email: "ada@example.com", redirectTo: "/reset" }, headers, label: `reset, ${label}` });
	}
});

scenario("open-csrf", "checks can be switched off", async (t) => {
	const browser = t.browser();
	await t.signUp(browser);
	const headers = { origin: "https://evil.example.net", "sec-fetch-site": "cross-site" };
	await browser.request("/update-user", { json: { name: "Eve" }, headers });
	await browser.request("/sign-in/social", { json: { provider: "google", callbackURL: "https://evil.example.net" }, headers });
	await browser.request("/sign-in/email", { json: { email: "ada@example.com", password, callbackURL: "https://evil.example.net" }, headers });
});
