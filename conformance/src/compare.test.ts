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

test("claims inside tokens are compared", () => {
	const other = trace() as any;
	const [header, payload, signature] = other.steps[0].response.body.jwt.split(".");
	const claims = JSON.parse(Buffer.from(payload, "base64url").toString());
	other.steps[0].response.body.jwt = [header, encode({ ...claims, admin: true }), signature].join(".");
	assert.match(compareTraces(trace(), other)[0]!.where, /admin$/);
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
