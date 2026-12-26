// Creates and checks test vectors with the published better-auth and jose
// packages.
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
const jose = require("jose");
const crypto = require("better-auth/crypto");
const { hkdf } = require("@noble/hashes/hkdf.js");
const { sha256 } = require("@noble/hashes/sha2.js");

const century = 100 * 365 * 86400;
const utf8 = (s) => new TextEncoder().encode(s);
const a = "secret-a-at-least-32-chars-long!!";
const b = "secret-b-at-least-32-chars-long!!";
const keyrings = {
	single: { secret: a },
	other: { secret: b },
	versioned: { versions: [[1, a]] },
	rotated: { versions: [[2, b], [1, a]], legacy: a },
	legacy: { versions: [[7, b]], legacy: a },
};
const configOf = (k) =>
	k.secret ?? { keys: new Map(k.versions), currentVersion: k.versions[0][0], ...(k.legacy && { legacySecret: k.legacy }) };
const algorithms = ["EdDSA", "Ed25519", "ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512"];
const claims = { sub: "user-1", name: "Zoë <b> \u2028", nested: { list: [1, 2.5, null] } };

// The error classes that the Go sentinels stand for.
const kinds = {
	ERR_JWS_INVALID: "malformed", ERR_JWT_INVALID: "malformed", ERR_JWE_INVALID: "malformed",
	ERR_JOSE_ALG_NOT_ALLOWED: "algorithm", ERR_JOSE_NOT_SUPPORTED: "algorithm",
	ERR_JWS_SIGNATURE_VERIFICATION_FAILED: "signature", ERR_JWT_EXPIRED: "expired", ERR_JWT_CLAIM_VALIDATION_FAILED: "claim",
	ERR_JWKS_NO_MATCHING_KEY: "no-key", ERR_JWKS_MULTIPLE_MATCHING_KEYS: "ambiguous", ERR_JWKS_INVALID: "key-set",
};
async function outcome(promise) {
	try {
		await promise;
		return { ok: true };
	} catch (e) {
		assert(kinds[e.code], e);
		return { ok: false, kind: kinds[e.code], message: e.message };
	}
}

// Payload and options of jwtVerify; times are far from any current date.
const past = 1000000000;
const future = 99999999999;
const full = { iss: "https://issuer", sub: "u", aud: ["a", "b"], exp: future, iat: past, nbf: past, azp: "a" };
const claimCases = [
	[full, {}],
	[{}, {}],
	[full, { issuer: "https://issuer", audience: "a", subject: "u" }],
	[full, { issuer: ["x", "https://issuer"], audience: ["x", "b"] }],
	[full, { issuer: "x" }], [full, { issuer: [] }], [full, { audience: "c" }], [full, { audience: [] }], [full, { subject: "x" }],
	[{ ...full, aud: "a" }, { audience: ["a"] }], [{ ...full, aud: "ab" }, { audience: "a" }], [{ ...full, aud: 1 }, { audience: "a" }], [{ ...full, aud: ["a", 1] }, { audience: "x" }],
	[{ ...full, iss: 5 }, { issuer: "5" }],
	[{}, { issuer: "x" }], [{}, { audience: "x" }], [{}, { subject: "x" }], [{}, { requiredClaims: ["iss", "sub", "exp"] }],
	[{}, { issuer: "x", audience: "x", subject: "x", requiredClaims: ["exp", "iat"] }],
	[{ iss: "x", aud: "y" }, { issuer: "x", audience: "z", requiredClaims: ["exp", "iat"] }],
	[{ exp: 0 }, {}], [{ exp: past }, {}], [{ exp: past }, { clockTolerance: 15 }], [{ exp: "1" }, {}], [{ exp: null }, {}],
	[{ nbf: future }, {}], [{ nbf: "1" }, {}], [{ iat: "1" }, {}], [{ iat: future }, {}],
	[{ iat: past }, { maxTokenAge: 60 }], [{ iat: future }, { maxTokenAge: 60 }], [{}, { maxTokenAge: 60 }], [{ iat: past, exp: past }, { maxTokenAge: 60 }],
	[full, { requiredClaims: ["azp"] }], [full, { requiredClaims: ["nonce"] }], [{ nonce: null }, { requiredClaims: ["nonce"] }],
	[full, { algorithms: ["HS256"] }], [full, { algorithms: ["RS256"] }], [full, { algorithms: [] }],
	[full, { typ: "JWT" }],
	[full, { typ: "jwt" }, { typ: "application/JWT" }], [full, { typ: "at+jwt" }, { typ: "at+JWT" }], [full, { typ: "application/at+jwt" }, { typ: "at+jwt" }],
	[full, { typ: "at+jwt" }, { typ: "JWT" }], [{}, { typ: "at+jwt", issuer: "x" }, { typ: "JWT" }],
];

async function signRaw(payload, header, key) {
	return new jose.CompactSign(utf8(JSON.stringify(payload))).setProtectedHeader(header).sign(key);
}

async function write() {
	const out = { keyrings, claims, keys: [], secretTokens: [], sealed: [], expired: [], claimCases: [], keySets: [], thumbprints: [] };

	for (const alg of algorithms) {
		const { publicKey, privateKey } = await jose.generateKeyPair(alg, { extractable: true });
		const publicJwk = await jose.exportJWK(publicKey);
		out.keys.push({
			alg,
			public: publicJwk,
			private: await jose.exportJWK(privateKey),
			pkcs8: await jose.exportPKCS8(privateKey),
			spki: await jose.exportSPKI(publicKey),
			thumbprint: await jose.calculateJwkThumbprint(publicJwk),
			token: await new jose.SignJWT(claims).setProtectedHeader({ alg, kid: "key-1", typ: "JWT" }).sign(privateKey),
		});
	}

	for (const secret of [a, "short", "pässwörd"]) {
		out.secretTokens.push({ secret, token: await crypto.signJWT(claims, secret, century) });
	}
	for (const [keyring, k] of Object.entries(keyrings)) {
		for (const salt of ["better-auth-session", "better-auth-account"]) {
			out.sealed.push({ keyring, salt, token: await crypto.symmetricEncodeJWT(claims, configOf(k), salt, century) });
		}
	}
	// The format before key ids: the same key, but no kid.
	const derived = hkdf(sha256, utf8(a), utf8("better-auth-session"), utf8("BetterAuth.js Generated Encryption Key"), 64);
	const encrypt = (header, exp, key = derived) => new jose.EncryptJWT(claims).setProtectedHeader(header).setIssuedAt().setExpirationTime(exp).encrypt(key);
	out.sealed.push({ keyring: "single", salt: "better-auth-session", noKeyId: true, token: await encrypt({ alg: "dir", enc: "A256CBC-HS512" }, future) });
	out.expired.push(await encrypt({ alg: "dir", enc: "A256CBC-HS512" }, past));
	out.expired.push(await crypto.symmetricEncodeJWT(claims, a, "better-auth-session", -16));
	out.wrongCipher = await encrypt({ alg: "dir", enc: "A256GCM" }, future, derived.slice(0, 32));

	const key = utf8(a);
	for (const [payload, options, header] of claimCases) {
		const token = await signRaw(payload, { alg: "HS256", ...header }, key);
		out.claimCases.push({ payload, options, header: header ?? {}, token, ...(await outcome(jose.jwtVerify(token, key, options))) });
	}

	const pair = async (alg, extra) => {
		const { publicKey, privateKey } = await jose.generateKeyPair(alg, { extractable: true });
		return { jwk: { ...(await jose.exportJWK(publicKey)), ...extra }, privateKey };
	};
	const rsa1 = await pair("RS256", { kid: "rsa-1" });
	const rsa2 = await pair("RS256", { kid: "rsa-2", alg: "RS256", use: "sig" });
	const ec = await pair("ES256", { kid: "ec" });
	const ed = await pair("EdDSA", { kid: "ed", key_ops: ["verify"] });
	const sets = {
		all: [rsa1.jwk, rsa2.jwk, ec.jwk, ed.jwk],
		one: [rsa1.jwk],
		encryption: [{ ...rsa1.jwk, use: "enc" }],
		operations: [{ ...rsa1.jwk, key_ops: ["encrypt"] }],
		otherAlg: [{ ...rsa1.jwk, alg: "RS512" }],
		duplicate: [rsa1.jwk, { ...rsa2.jwk, kid: "rsa-1" }],
		unknown: [{ kty: "FOO", kid: "x" }, { kty: "AKP", kid: "y", pub: "AA" }, { kty: "oct", k: "AAAA", kid: "rsa-1" }, rsa1.jwk],
		noKid: [{ ...rsa1.jwk, kid: undefined }],
		empty: [],
	};
	const signers = [
		["RS256", "rsa-1", rsa1], ["RS256", undefined, rsa1], ["RS256", "rsa-2", rsa2], ["RS256", "missing", rsa1], ["RS256", "rsa-2", rsa1],
		["ES256", "ec", ec], ["ES256", undefined, ec], ["EdDSA", "ed", ed], ["EdDSA", "ec", ed],
	];
	for (const [name, keys] of Object.entries(sets)) {
		for (const [alg, kid, signer] of name === "all" ? signers : signers.slice(0, 2)) {
			const token = await signRaw({ sub: "u" }, { alg, ...(kid && { kid }) }, signer.privateKey);
			const set = { keys: JSON.parse(JSON.stringify(keys)) };
			out.keySets.push({ name, alg, kid: kid ?? "", set, token, ...(await outcome(jose.jwtVerify(token, jose.createLocalJWKSet(set)))) });
		}
	}
	const token = await signRaw({ sub: "u" }, { alg: "HS256", kid: "rsa-1" }, key);
	const set = { keys: sets.unknown };
	out.keySets.push({ name: "hmac", alg: "HS256", kid: "rsa-1", set, token, ...(await outcome(jose.jwtVerify(token, jose.createLocalJWKSet(set)))) });

	const oct = { kty: "oct", k: jose.base64url.encode(derived) };
	out.thumbprints.push({ jwk: oct, thumbprint: await jose.calculateJwkThumbprint(oct) });
	console.log(JSON.stringify(out, null, "\t"));
}

async function check(file) {
	const go = JSON.parse(readFileSync(file, "utf8"));
	let n = 0;
	const same = (payload) => {
		const { iat, exp, jti, ...rest } = payload;
		assert.deepEqual(rest, claims);
		n++;
	};
	for (const { alg, public: jwk, private: privateJwk, token } of go.keys) {
		const { payload, protectedHeader } = await jose.jwtVerify(token, await jose.importJWK(jwk, alg), { algorithms: [alg] });
		assert.deepEqual(protectedHeader, { alg, kid: "go-key", typ: "JWT" });
		same(payload);
		// The exported private key signs, and the exported set verifies.
		const signed = await new jose.SignJWT(claims).setProtectedHeader({ alg, kid: "go-key" }).sign(await jose.importJWK(privateJwk, alg));
		same((await jose.jwtVerify(signed, jose.createLocalJWKSet({ keys: [jwk] }))).payload);
	}
	for (const { secret, token } of go.secretTokens) same(await crypto.verifyJWT(token, secret));
	for (const { keyring, salt, token } of go.sealed) {
		same(await crypto.symmetricDecodeJWT(token, configOf(keyrings[keyring]), salt));
		assert.equal(await crypto.symmetricDecodeJWT(token, configOf(keyrings[keyring]), "another salt"), null);
	}
	assert(n > 30);
	console.log(`jose: node accepted all ${n} tokens`);
}

const [mode, file] = process.argv.slice(2);
await (mode === "check" ? check(file) : write());
