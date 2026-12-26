import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { compareTraces, isRandom } from "./compare.ts";
import type { Exchange, Trace } from "./trace.ts";

const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const id = (length = 32) => [...randomBytes(length)].map((b) => letters[b % letters.length]).join("");
const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");

/** A trace like one run would leave, with fresh random values and times. */
function trace(startedAt = 1_800_000_000_000 + Math.floor(Math.random() * 1e9)): Trace {
	const at = (seconds: number) => new Date(startedAt + seconds * 1000 + Math.random() * 300).toISOString();
	const [user, token] = [id(), id()];
	const signature = randomBytes(32).toString("base64");
	const jwt = `${encode({ alg: "HS256" })}.${encode({ sub: user, iat: Math.floor(startedAt / 1000), exp: Math.floor(startedAt / 1000) + 3600 })}.${randomBytes(32).toString("base64url")}`;
	const exchange = (label: string, body: unknown, headers: Record<string, string> = {}): Exchange => ({
		kind: "http",
		label,
		startedAt,
		request: { method: "POST", url: "/api/auth/x", headers: {}, body: { email: "ada@example.com" } },
		response: { status: 200, headers: { "content-type": "application/json", date: String(Math.random()), ...headers }, cookies: [{ name: "better-auth.session_token", value: encodeURIComponent(`${token}.${signature}`), attributes: { "max-age": "604800", path: "/", httponly: true, samesite: "Lax" } }], body },
	});
	return {
		startedAt,
		finishedAt: startedAt + 500,
		steps: [
			exchange("sign up", { token, user: { id: user, name: "Ada", createdAt: at(0), image: null }, jwt }),
			exchange("redirect", undefined, { location: `https://app.example.com/callback?token=${id(24)}&state=abc` }),
			exchange("list", [{ id: user, expiresAt: at(604_800), count: 5 }]),
			{ kind: "observation", label: "seen", startedAt, value: { valid: true, code: String(100_000 + Math.floor(Math.random() * 899_999)) } },
		],
		outgoing: [exchange("POST idp.example.com/token", undefined)],
		outbox: [{ type: "mail", to: "ada@example.com", url: `http://localhost/verify?token=${jwt}&callbackURL=%2F` }],
		database: { user: [{ id: user, email: "ada@example.com", emailVerified: false }, { id: id(), email: "bob@example.com", emailVerified: true }] },
	};
}

test("traces with other random values and times are equal", () => {
	for (let i = 0; i < 500; i++) assert.deepEqual(compareTraces(trace(), trace()), []);
});

/** Every leaf of a value, as a path. */
function* leaves(value: unknown, path: (string | number)[] = []): Generator<(string | number)[]> {
	if (typeof value === "object" && value !== null) for (const [key, child] of Object.entries(value)) yield* leaves(child, [...path, Array.isArray(value) ? Number(key) : key]);
	else yield path;
}
const get = (root: any, path: (string | number)[]) => path.reduce((at, key) => at[key], root);
const set = (root: any, path: (string | number)[], value: unknown) => {
	get(root, path.slice(0, -1))[path.at(-1)!] = value;
};

const ignored = /startedAt|finishedAt|\.date$|^outgoing\.\d+\.(kind|label|response)|request\.(method|url)$|^steps\.\d+\.kind/;

test("a change to any member is a difference", () => {
	for (const path of leaves(trace())) {
		const name = path.join(".");
		if (get(trace(), path) === undefined) continue;
		if (ignored.test(name) && !name.startsWith("outgoing.0.request")) continue;
		const changed = trace();
		const old = get(changed, path);
		set(changed, path, typeof old === "number" ? old + 1 : typeof old === "boolean" ? !old : old === null ? "" : `${old}!`);
		assert.notDeepEqual(compareTraces(trace(), changed), [], `changed ${name}`);
		if (/cookies\.0\.(name|value)$|\.label$|request\.(method|url)$/.test(name)) continue; // Always present.
		const removed = trace();
		delete get(removed, path.slice(0, -1))[path.at(-1)!];
		assert.notDeepEqual(compareTraces(trace(), removed), [], `removed ${name}`);
	}
});

test("null and absent differ", () => {
	const other = trace() as any;
	delete other.steps[0].response.body.user.image;
	assert.equal(compareTraces(trace(), other).length, 1);
});

test("times far apart differ", () => {
	const other = trace() as any;
	other.steps[2].response.body[0].expiresAt = new Date(other.startedAt + 86_400_000).toISOString();
	assert.equal(compareTraces(trace(), other).length, 1);
});

test("a repeated random value has to repeat on the other side", () => {
	const other = trace() as any;
	other.steps[2].response.body[0].id = id();
	const [difference] = compareTraces(trace(), other);
	assert.match(difference!.note!, /the reference repeats the value/);
});

test("random values need the same length and alphabet", () => {
	const shorter = trace() as any;
	shorter.database.user[1].id = id(24);
	assert.equal(compareTraces(trace(), shorter).length, 1);
	const hex = trace() as any;
	hex.database.user[1].id = randomBytes(16).toString("hex");
	assert.equal(compareTraces(trace(), hex).length, 1);
});

/** A trace with one random value per step. */
const codes = (key: string, values: string[]): Trace => ({ ...trace(1_800_000_000_000), outgoing: [], outbox: [], database: {}, steps: values.map((value) => ({ kind: "observation", label: "code", startedAt: 0, value: { [key]: value } })) });
const draw = (alphabet: string, length: number, count: number) => Array.from({ length: count }, () => Array.from({ length }, () => alphabet[Math.floor(Math.random() * alphabet.length)]).join(""));
const digits = "0123456789";
const deviceCodes = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

test("a short random value may leave out a part of its alphabet", () => {
	const equal = (key: string, x: string[], y: string[]) => assert.deepEqual(compareTraces(codes(key, x), codes(key, y)), [], `${x} and ${y}`);
	equal("user_code", ["23456789"], ["ABCDEFGH"]);
	equal("user_code", ["23456789"], ["ABCDEFG2"]);
	equal("user_code", ["K7MNPQRS", "ABCDEFGH", "WXYZABCD"], ["XYZ23456", "23456789", "JKLMNPQ2"]);
	equal("token", ["abcdefghijkm234567nopqrs"], ["ABCDEfghijkm234567nopqrs"]);
	for (let i = 0; i < 100; i++) {
		const states = () => [...draw(letters + "-_", 32, 1), ...draw("0123456789abcdef", 1500, 2), ...draw(letters + "-_", 32, 1)];
		equal("state", states(), states());
	}
	for (let i = 0; i < 20_000; i++) equal("user_code", draw(deviceCodes, 8, 3), draw(deviceCodes, 8, 3));
	for (let i = 0; i < 200; i++) equal("user_code", draw(deviceCodes, 8, 100), draw(deviceCodes, 8, 100));
	for (const length of [8, 16, 20, 24, 32]) for (let i = 0; i < 5_000; i++) equal("code", draw(letters, length, 2), draw(letters, length, 2));
});

test("a value in another case is no further random value", () => {
	const both = (code: string) => [code, code.toLowerCase()];
	assert.deepEqual(compareTraces(codes("user_code", both("AE8869A6")), codes("user_code", both("BZDTAM5L"))), []);
	assert.deepEqual(compareTraces(codes("user_code", both("98879846")), codes("user_code", both("VPFZ3L2P"))), []);
	assert.deepEqual(compareTraces(codes("user_code", both("VPFZ3L2P")), codes("user_code", both("98879846"))), []);
	for (let i = 0; i < 5_000; i++) {
		const [x, y] = [both(draw(deviceCodes, 8, 1)[0]!), both(draw(deviceCodes, 8, 1)[0]!)];
		assert.deepEqual(compareTraces(codes("user_code", x), codes("user_code", y)), [], `${x} and ${y}`);
	}
	assert.equal(compareTraces(codes("user_code", both("AE8869A6")), codes("user_code", ["BZDTAM5L", "BZDTAM5L"])).length, 1, "not in lower case");
});

test("another alphabet is a difference", () => {
	const lower = "abcdefghijklmnopqrstuvwxyz";
	for (const [key, x, y] of [
		["otp", draw(digits, 6, 1), ["ABCDEF"]],
		["otp", draw(digits, 6, 1), ["12345a"]],
		["user_code", draw(deviceCodes, 8, 3), draw(digits, 8, 3)],
		["user_code", draw(digits, 8, 3), draw(deviceCodes, 8, 3)],
		["token", draw(letters, 32, 1), draw("0123456789abcdef", 32, 1)],
		["token", draw(letters, 32, 2), draw(lower + digits, 32, 2)],
		["token", draw(letters, 24, 3), draw(lower + digits, 24, 3)],
		["token", draw(letters, 24, 3), draw(letters.slice(0, 26) + digits, 24, 3)],
	] as const) {
		const differences = compareTraces(codes(key, [...x]), codes(key, [...y]));
		assert.ok(differences.some((d) => d.note === "another alphabet"), `${key}: ${x} and ${y}: ${JSON.stringify(differences)}`);
	}
});

test("user codes match in texts and signed queries", () => {
	const page = (code: string, other = code) => codes("page", [{ user_code: code }, { error_description: `Send the user to /oauth2/authorize?user_code=${other}.` }, { oauth_query: `user_code=${other}&scope=openid+profile` }] as any);
	assert.deepEqual(compareTraces(page("YB9ZCCWU"), page("DVCXKDTZ")), []);
	assert.equal(compareTraces(page("YB9ZCCWU"), page("DVCXKDTZ", "JNXK23RW")).length, 2, "another code");
	const [a, b] = [page("YB9ZCCWU"), page("DVCXKDTZ")] as any[];
	b.steps[2].value.page.oauth_query = "user_code=DVCXKDTZ&scope=openid";
	assert.equal(compareTraces(a, b).length, 1, "another scope");
});

test("claims inside tokens are compared", () => {
	const other = trace() as any;
	const [header, payload, signature] = other.steps[0].response.body.jwt.split(".");
	const claims = JSON.parse(Buffer.from(payload, "base64url").toString());
	other.steps[0].response.body.jwt = [header, encode({ ...claims, admin: true }), signature].join(".");
	assert.match(compareTraces(trace(), other)[0]!.where, /admin$/);
});

test("the signature of a cached session may repeat with its content", () => {
	const cache = (...times: number[]) => codes("cookie", times.map((ms) => encode({ session: { updatedAt: 1_800_000_000_000 + ms }, signature: randomBytes(32).toString("base64url") })));
	const same = cache(5);
	same.steps.push(...same.steps);
	assert.deepEqual(compareTraces(cache(5, 6), same), []);
	const unsigned = codes("cookie", [encode({ session: { updatedAt: 1_800_000_000_000 }, signature: "" })]);
	assert.equal(compareTraces(cache(5), unsigned).length, 1);
});

test("the order of rows and of server requests does not matter", () => {
	const other = trace();
	other.database.user!.reverse();
	assert.deepEqual(compareTraces(trace(), other), []);
});

test("the order of a list is a remark", () => {
	const [a, b] = [trace(), trace()] as any[];
	a.steps[2].response.body = [{ n: 1 }, { n: 2 }];
	b.steps[2].response.body = [{ n: 2 }, { n: 1 }];
	const differences = compareTraces(a, b);
	assert.equal(differences.length, 1);
	assert.equal(differences[0]!.soft, true);
});

test("ciphertext is one random value with and without padding", () => {
	const encrypted = (bytes: number) => {
		const t = trace() as any;
		const xml = `<Response><EncryptedAssertion><CipherValue>${randomBytes(bytes).toString("base64")}</CipherValue></EncryptedAssertion></Response>`;
		t.steps[0].request.body = { SAMLResponse: Buffer.from(xml).toString("base64") };
		return t as Trace;
	};
	for (const bytes of [4041, 4042, 4043, 200]) {
		for (let i = 0; i < 20; i++) assert.deepEqual(compareTraces(encrypted(bytes), encrypted(bytes)), [], `${bytes} bytes`);
		assert.equal(compareTraces(encrypted(bytes), encrypted(bytes + 3)).length, 1, "another size");
	}
});

test("words are not random values", () => {
	for (const word of ["EMAIL_PASSWORD_SIGN_UP_DISABLED", "requestPasswordResetCallback", "organization", "urn:ietf:params", "get-full-organization", "INVALID_CALLBACK_URL", "newUserCallbackURL"]) assert.equal(isRandom(word), false, word);
	assert.notDeepEqual(compareTraces({ ...trace(), outbox: ["USER_ALREADY_EXISTS"] }, { ...trace(), outbox: ["USER_ALREADY_MISSING".slice(0, 19)] }), []);
});

test("a DPoP nonce is a time with a signature", () => {
	const answer = (seconds: number, nonce?: string) => {
		const t = trace(1_800_000_000_000);
		const stamp = Buffer.alloc(8);
		stamp.writeBigUInt64BE(BigInt(1_800_000_000 + seconds));
		set(t, ["steps", 0, "response", "headers", "dpop-nonce"], nonce ?? `${stamp.toString("base64url")}.${randomBytes(32).toString("base64url")}`);
		return t;
	};
	assert.deepEqual(compareTraces(answer(0), answer(1)), []);
	assert.equal(compareTraces(answer(0), answer(600)).length, 1);
	assert.equal(compareTraces(answer(0), answer(0, "something else")).length, 1);
});
