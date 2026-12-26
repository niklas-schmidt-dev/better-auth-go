// Creates and checks test vectors with the published better-auth and
// better-call packages.
//
//   node vectors.mjs write > vectors.json   vectors that the Go tests read
//   node vectors.mjs check go.json          values written by the Go tests,
//                                           see TestWriteVectors
//
// NPM_DIR is a directory with better-auth in its node_modules.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { join } from "node:path";

const npm = process.env.NPM_DIR ?? join(homedir(), ".cache/better-auth-go/npm");
const require = createRequire(join(npm, "/"));
const call = require("better-call");
const cookies = require("better-auth/cookies");
const { createHMAC } = require("@better-auth/utils/hmac");
const { base64Url } = require("@better-auth/utils/base64");
const { betterAuth } = require("better-auth");
const { memoryAdapter } = require("better-auth/adapters/memory");

const secret = "secret-a-at-least-32-chars-long!!";
const epoch = "1970-01-01T00:00:00.000Z";
const values = ["", "abc", "a b;c,d=e\"f\\g", "-_.!~*'()", "é漢字🍪", "\u0000\n%41", "abc.def+/="];

// Attributes in JavaScript spelling; expires as ISO text.
const attributes = [
	{},
	{ httpOnly: true, secure: true, sameSite: "lax", path: "/", maxAge: 604800 },
	{ maxAge: 0, path: "/" },
	{ maxAge: 34560000, domain: "example.com", path: "/a b" },
	{ maxAge: 34560001 },
	{ expires: epoch, sameSite: "strict" },
	{ expires: "2024-02-29T23:59:59.999Z", domain: "example.com" },
	{ expires: "2999-01-01T00:00:00.000Z" },
	{ sameSite: "none" },
	{ sameSite: "none", partitioned: true, httpOnly: true, path: "/" },
	{ partitioned: true },
	{ domain: "example.com", path: "/x", secure: false },
];
const names = ["better-auth.session_token", "__Secure-better-auth.session_token", "__Host-session", "__host-session", "__SECURE-x"];

const requestHeaders = [
	"", ";", "=", "a", "a=", "=a", "a=1", "a=1; b=2", "a=1;b=2;\tc=3", " a = 1 ; b = 2 ",
	"a=1; a=2; b=3; a=4", "a=b=c=d", "a; b=1", "a;b;c=1", "a=1;;b=2", "a=1; =2; b=3", "valid=1; ; =orphan; locale=en",
	'a="quoted"', 'a="', 'a=""', 'a="x', 'a=x"', 'a="with space"; b=2', 'a="1;2"',
	"a=%41%20b", "a=%", "a=%4", "a=%zz", "a=%C3%A9", "a=%C3", "a=%C3%28", "a=%ED%A0%80", "a=%F0%9F%8D%AA", "a=%C0%80", "a=%C3x%A9", "a=100%25", "a=%E6%BC%A2x%E5%AD%97",
	"bad name=v1; ok=v2; bad,name=v3; bad:name=v4", 'a=ok; b=has\rcr; c=has"quote; d=has\\slash', "a=hello world; b=v1,v2",
	"a=ok\r; b\r=1; c=v\nv; d=ok", "a=\u00011", "a.0=x; a.1=y", "__Secure-a=1; a=2",
	"$Version=1; a=2", "a=1, b=2",
	"better-auth.session_token=session-token.signature; better-auth.session_data=session-data.signature",
	"better-auth.session_token=session-token.signature=;better-auth.session_data=session-data.signature=",
	"a=1; b=2;c=3;\td=4",
];
const setCookieHeaders = [
	"", ",", "a=1", "a=1; Path=/, b=2; Path=/", "a=1, b=2", "a=1,b=2", "a=1,  b=2", "a=1, b", "a=x,y; Path=/", "a=x,y=z",
	"a=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Path=/, b=2; Expires=Thu, 22 Oct 2015 07:28:00 GMT; Path=/",
	"session=xyz; Expires=Mon, 01 Jan 2026 00:00:00 GMT, token=abc",
	"a=1; Expires=Sunday, 06-Nov-94 08:49:37 GMT, b=2",
	"a=1; Path=/; HttpOnly, b=2; Expires=Mon, 01 Jan 2026 00:00:00 GMT; Secure, c=3; SameSite=Lax",
	"session=xyz; Path=/; Secure; HttpOnly; SameSite=None; Partitioned",
	"token=hello%20world%3Dfoo; Path=/", 'token="abc"; Path=/', "a=1; path=/x; PATH=/y; max-age=300; samesite=STRICT; domain=example.com",
	"a=1; Max-Age=; Path=; Domain=; SameSite=", "a=1; Max-Age=0", "a=1; Max-Age=abc", "a=1; Path = /x ", "=1; Path=/", "a; Path=/", "a=1; x=y; Secure",
	"session_data=testsessiondata; Path=/; Expires=Mon, 02 Mar 2026 05:42:16 GMT; Max-Age=300; Secure; HttpOnly; SameSite=lax",
	"a=1, a=2, b=3", "a=1,", ",a=1", "a=b=c; Path=/", "a=1;;Path=/", "a=1; Expires=Mon, 02-Mar-2026 05:42:16 GMT",
];

const attempt = (f) => {
	try {
		return { header: f() };
	} catch {
		return { error: true };
	}
};
const optionsOf = (o) => ({ ...o, ...(o.expires && { expires: new Date(o.expires) }) });
const spell = (o) => {
	const { value, ...rest } = o;
	const parsed = cookies.toCookieOptions(o);
	const expires = parsed.expires && !Number.isNaN(parsed.expires.getTime()) ? parsed.expires.toISOString() : undefined;
	return { ...parsed, expires, maxAge: Number.isNaN(parsed.maxAge) ? undefined : parsed.maxAge };
};
const headersOf = (cookie) => new Headers(cookie ? { cookie } : {});
// Headers trims and rejects some characters, so the mock keeps the text as is.
const rawHeaders = (cookie) => ({ get: () => cookie, set() {} });

function store(name, value, options, request) {
	let warned = false;
	const logger = { warn: () => (warned = true), debug() {} };
	const s = cookies.createSessionStore(name, options, { headers: rawHeaders(request), context: { logger } });
	return { cookies: s.chunk(value, options).map((c) => ({ name: c.name, value: c.value, ...c.attributes })), tooLarge: warned };
}

async function compact(payload, expiresAt) {
	const signature = await createHMAC("SHA-256", "base64urlnopad").sign(secret, JSON.stringify({ ...payload, expiresAt }));
	return base64Url.encode(JSON.stringify({ session: payload, expiresAt, signature }), { padding: false });
}

async function signUp(strategy) {
	const auth = betterAuth({
		baseURL: "http://localhost:3000",
		secret,
		database: memoryAdapter({ user: [], session: [], account: [], verification: [] }),
		emailAndPassword: { enabled: true },
		session: { cookieCache: { enabled: true, strategy } },
		telemetry: { enabled: false },
		logger: { disabled: true },
	});
	const response = await auth.handler(
		new Request("http://localhost:3000/api/auth/sign-up/email", {
			method: "POST",
			headers: { "content-type": "application/json", origin: "http://localhost:3000" },
			body: JSON.stringify({ name: "Zoë <b> \u2028", email: "test@example.com", password: "password1234" }),
		}),
	);
	assert.equal(response.status, 200);
	const { token } = await response.json();
	return { strategy, token, setCookie: response.headers.getSetCookie() };
}

const payload = { session: { id: "s1", token: "t\"1\"<>&\u2028é", n: 1.5, big: 1e21, nil: null }, user: { id: "u1", tags: ["a", { b: true }] }, updatedAt: 1700000000000, version: "1" };

async function write() {
	const out = { secret, serialize: [], signed: [], request: [], setCookie: [], chunks: [], joined: [], onRequest: [], sessions: [], compact: [], signUps: [] };
	for (const name of names)
		for (const options of attributes)
			out.serialize.push({ name, value: "v 1", options, ...attempt(() => call.serializeCookie(name, "v 1", optionsOf(options))) });
	for (const value of values) {
		out.serialize.push({ name: "x", value, options: {}, ...attempt(() => call.serializeCookie("x", value, {})) });
		out.signed.push({ value, header: await call.serializeSignedCookie("x", value, secret, { path: "/" }) });
	}
	for (const header of requestHeaders) {
		out.request.push({ header, lenient: [...call.parseCookies(header)], strict: [...cookies.parseCookies(header)] });
	}
	for (const header of setCookieHeaders) {
		out.setCookie.push({
			header,
			split: cookies.splitSetCookieHeader(header),
			parsed: [...cookies.parseSetCookieHeader(header)].map(([name, c]) => ({ name, value: c.value, ...spell(c) })),
		});
	}
	const options = { path: "/", httpOnly: true, sameSite: "lax", secure: true, maxAge: 300 };
	const stale = "x.0=old; x.1=old; x.2=old; x=old; x.01=no; x.y=no; other=1; x.10=old";
	for (const [length, request] of [[0, ""], [10, ""], [10, stale], [3991, ""], [3992, ""], [3993, ""], [7984, ""], [7985, ""], [9000, ""], [9000, stale], [399200, ""], [399201, ""], [420000, stale]]) {
		const { cookies: set, tooLarge } = store("x", "0123456789".repeat(length / 10 + 1).slice(0, length), options, request);
		out.chunks.push({ length, request, options, tooLarge, set: set.map(({ value, ...c }) => ({ ...c, length: value.length })) });
	}
	{
		const name = "n".repeat(4100);
		const { cookies: set, tooLarge } = store(name, "1", options, "");
		out.chunks.push({ name, length: 1, request: "", options, tooLarge, set });
	}
	for (const request of ["x=1; x.0=2", "x.0=a; x.1=b", "x.1=b;x.0=a", "x.10=k; x.2=c; x.0=a", "x=; x.0=a", "x.0junk=a", "x.nested.0=a", "x.01=a", "x.-1=a", "x.0=%41%42; x.1=c", "y=1", "x.0=a; x.0=b"]) {
		const parsed = call.parseCookies(request);
		out.joined.push({ request, value: cookies.getChunkedCookie({ headers: rawHeaders(request), getCookie: (n) => parsed.get(n) || null }, "x") ?? "" });
	}
	for (const [request, name, value] of [["", "a", "1"], ["preference=dark; locale=en", "a", "b"], ["a=stale; locale=en", "a", "fresh"], ["valid=1; ; =orphan; locale=en", "a", "b"], ["locale=en", "session", "foo;bar=baz"], ["", "token", '"abc"'], ["b=%41 x", "bad name", "1"]]) {
		const headers = headersOf(request);
		cookies.setRequestCookie(headers, name, value);
		out.onRequest.push({ request, name, value, result: headers.get("cookie") });
	}
	for (const [request, ...setCookies] of [["", "a=1; Path=/"], ["", "a=1; Path=/", "b=2; Path=/"], ["a=old; b=keep", "a=new; Path=/"], ["session=safe", "pref=foo%3Bbar=hello; Path=/"], ["", 'token="abc"; Path=/'], ["", "a=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT, b=2"]]) {
		const headers = headersOf(request);
		cookies.applySetCookies(headers, setCookies);
		out.onRequest.push({ request, setCookies, result: headers.get("cookie") });
	}
	for (const [request, config] of [
		["better-auth.session_token=t"], ["better-auth-session_token=t"], ["__Secure-better-auth-session_token=t"],
		["better-auth.session_token=stale; __Secure-better-auth.session_token=current"], ["better-auth.session_token=stale; __Secure-better-auth.session_token="],
		["p.n=t; better-auth.session_token=x", { cookiePrefix: "p", cookieName: "n" }], ["other=1"], ["better-auth.session_token=a%2Eb%3D"],
		["preference=dark;better-auth.session_token=token-123"],
	]) {
		out.sessions.push({ request, prefix: config?.cookiePrefix ?? "", name: config?.cookieName ?? "", value: cookies.getSessionCookie(headersOf(request), config) ?? "" });
	}
	out.compact.push({ payload, expiresAt: 4102444800000, value: await compact(payload, 4102444800000) });
	for (const strategy of ["compact", "jwt", "jwe"]) out.signUps.push(await signUp(strategy));
	console.log(JSON.stringify(out, null, "\t"));
}

async function check(file) {
	const go = JSON.parse(readFileSync(file, "utf8"));
	const headers = new Headers({ cookie: go.signed.map(({ name, header }) => header.split(";")[0]).join("; ") });
	const ctx = await call.createInternalContext({ headers }, { options: {}, path: "/" });
	for (const { name, value } of go.signed) assert.equal(await ctx.getSignedCookie(name, secret), value);
	const cache = await cookies.getCookieCache(new Headers({ cookie: `better-auth.session_data=${go.compact}` }), { secret, isSecure: false, strategy: "compact" });
	assert.equal(cache?.session.token, "token");
	assert.equal(cache?.user.name, "Zoë <b> \u2028");
	console.log(`cookie: node accepted ${go.signed.length} signed cookies and the compact session`);
}

const [mode, file] = process.argv.slice(2);
await (mode === "check" ? check(file) : write());
