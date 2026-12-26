// Creates and checks test vectors with the published better-auth package.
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
const crypto = require("better-auth/crypto");
const { scryptAsync } = require("@noble/hashes/scrypt.js");
const { derivePurposeKey } = await import(join(npm, "node_modules/better-auth/dist/crypto/purpose.mjs"));

const a = "secret-a-at-least-32-chars-long!!";
const b = "secret-b-at-least-32-chars-long!!";
const purposes = ["oauth-state-cookie", "oauth-proxy-state", "oauth-proxy-package", "oauth-proxy-profile", "oauth-link-session-token"];

// Keyrings as {current, versions: [[version, secret]], legacy} or {secret}.
const keyrings = {
	single: { secret: a },
	unicode: { secret: "pässwörd-секрет-秘密" },
	versioned: { versions: [[1, a]] },
	rotated: { versions: [[2, b], [1, a]], legacy: a },
	legacy: { versions: [[7, b]], legacy: a },
};
const configOf = (k) =>
	k.secret ?? { keys: new Map(k.versions), currentVersion: k.versions[0][0], ...(k.legacy && { legacySecret: k.legacy }) };

const texts = ["", "hello world", "zażółć gęślą jaźń 🔑\u0000", "x".repeat(5000)];
const passwords = [
	"mySecurePassword123!",
	"",
	"пароль123!",
	"비밀번호🔑密码🔒パスワード",
	"e\u0301", // NFKC composes
	"\ufb01le \u2460 \u212b \u1e9b\u0323 \uff21", // compatibility forms
	"\u1100\u1161\u11a8", // conjoining jamo
	"x".repeat(10000),
];

async function write() {
	const out = { keyrings, passwords: [], encrypted: [], purposes: [], signatures: [] };
	for (const password of passwords) {
		out.passwords.push({ password, hash: await crypto.hashPassword(password) });
		// Older releases always used this implementation.
		const salt = globalThis.crypto.randomUUID().replaceAll("-", "");
		const key = await scryptAsync(password.normalize("NFKC"), salt, { N: 16384, r: 16, p: 1, dkLen: 64 });
		out.passwords.push({ password, hash: `${salt}:${Buffer.from(key).toString("hex")}` });
	}
	for (const [keyring, k] of Object.entries(keyrings)) {
		const key = configOf(k);
		for (const text of texts) {
			out.encrypted.push({ keyring, text, value: await crypto.symmetricEncrypt({ key, data: text }) });
			out.signatures.push({ keyring, text, value: await crypto.makeSignature(text, k.secret ?? k.versions[0][1]) });
		}
		for (const purpose of purposes) {
			const derived = derivePurposeKey(key, purpose);
			out.purposes.push({ keyring, purpose, text: "profile", value: await crypto.symmetricEncrypt({ key: derived, data: "profile" }) });
		}
	}
	console.log(JSON.stringify(out, null, "\t"));
}

async function check(file) {
	const go = JSON.parse(readFileSync(file, "utf8"));
	let n = 0;
	for (const { password, hash } of go.passwords) {
		assert(await crypto.verifyPassword({ hash, password }), password);
		assert(!(await crypto.verifyPassword({ hash, password: password + "." })));
		n++;
	}
	for (const { keyring, text, value } of go.encrypted) {
		assert.equal(await crypto.symmetricDecrypt({ key: configOf(keyrings[keyring]), data: value }), text);
		n++;
	}
	for (const { keyring, purpose, text, value } of go.purposes) {
		const key = derivePurposeKey(configOf(keyrings[keyring]), purpose);
		assert.equal(await crypto.symmetricDecrypt({ key, data: value }), text);
		n++;
	}
	assert(n > 40);
	console.log(`secret: node accepted all ${n} values`);
}

const [mode, file] = process.argv.slice(2);
await (mode === "check" ? check(file) : write());
