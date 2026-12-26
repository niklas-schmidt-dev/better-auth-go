import { createHash, createHmac, createPrivateKey, createPublicKey, type KeyObject, sign } from "node:crypto";

const sha256 = (data: Uint8Array | string) => createHash("sha256").update(data).digest();
const b64 = (data: Uint8Array) => Buffer.from(data).toString("base64url");

function cbor(value: unknown): Buffer {
	const head = (major: number, n: number) => (n < 24 ? Buffer.from([(major << 5) | n]) : n < 256 ? Buffer.from([(major << 5) | 24, n]) : Buffer.from([(major << 5) | 25, n >> 8, n & 255]));
	if (typeof value === "number") return value >= 0 ? head(0, value) : head(1, -1 - value);
	if (typeof value === "string") return Buffer.concat([head(3, Buffer.byteLength(value)), Buffer.from(value)]);
	if (value instanceof Uint8Array) return Buffer.concat([head(2, value.length), value]);
	if (value instanceof Map) return Buffer.concat([head(5, value.size), ...[...value].flatMap(([k, v]) => [cbor(k), cbor(v)])]);
	throw new Error(`cbor: ${typeof value}`);
}

type Credential = { id: Buffer; key: KeyObject; counter: number; userHandle: string };
export type Behavior = { origin?: string; rpId?: string; userVerified?: boolean; challenge?: string; counter?: number; type?: string; corruptSignature?: boolean };

/** A software WebAuthn authenticator with ES256 keys and "none" attestation.
 * Keys and ids derive from the seed, so both runs register the same passkey. */
export class Authenticator {
	private readonly seed: string;
	private readonly origin: string;
	readonly credentials: Credential[] = [];

	constructor(seed = "authenticator", origin = "http://localhost:3000") {
		this.seed = seed;
		this.origin = origin;
	}

	private clientData(type: string, challenge: string, behavior: Behavior) {
		return Buffer.from(JSON.stringify({ type: behavior.type ?? type, challenge: behavior.challenge ?? challenge, origin: behavior.origin ?? this.origin, crossOrigin: false }));
	}

	private authenticatorData(rpId: string, flags: number, counter: number, attested = Buffer.alloc(0)) {
		const tail = Buffer.alloc(5);
		tail[0] = flags;
		tail.writeUInt32BE(counter, 1);
		return Buffer.concat([sha256(rpId), tail, attested]);
	}

	/** Answers navigator.credentials.create(). */
	create(options: any, behavior: Behavior = {}) {
		const n = this.credentials.length;
		// Any 32-byte value below the group order is a private key.
		const d = sha256(`${this.seed}/${n}`);
		d[0]! &= 0x7f;
		const key = p256(d);
		const id = sha256(`${this.seed}/id/${n}`).subarray(0, 16);
		this.credentials.push({ id, key, counter: 0, userHandle: options.user.id });
		const jwk = createPublicKey(key).export({ format: "jwk" });
		const cose = cbor(new Map<number, unknown>([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x!, "base64url")], [-3, Buffer.from(jwk.y!, "base64url")]]));
		const length = Buffer.alloc(2);
		length.writeUInt16BE(id.length);
		const attested = Buffer.concat([Buffer.alloc(16), length, id, cose]);
		const flags = 0x41 | (behavior.userVerified === false ? 0 : 0x04) | 0x18;
		const authData = this.authenticatorData(behavior.rpId ?? options.rp.id, flags, behavior.counter ?? 0, attested);
		const clientDataJSON = this.clientData("webauthn.create", options.challenge, behavior);
		return {
			id: b64(id),
			rawId: b64(id),
			type: "public-key",
			clientExtensionResults: {},
			authenticatorAttachment: "platform",
			response: { clientDataJSON: b64(clientDataJSON), attestationObject: b64(cbor(new Map<string, unknown>([["fmt", "none"], ["attStmt", new Map()], ["authData", authData]]))), transports: ["internal", "hybrid"] },
		};
	}

	/** Answers navigator.credentials.get() with one of its credentials. */
	get(options: any, behavior: Behavior = {}, index = this.credentials.length - 1) {
		const credential = this.credentials[index]!;
		credential.counter = behavior.counter ?? credential.counter + 1;
		const flags = 0x01 | (behavior.userVerified === false ? 0 : 0x04) | 0x18;
		const authData = this.authenticatorData(behavior.rpId ?? options.rpId, flags, credential.counter);
		const clientDataJSON = this.clientData("webauthn.get", options.challenge, behavior);
		// DER signatures vary between 68 and 72 bytes. A fixed size keeps the
		// requests of both runs comparable.
		let signature: Buffer;
		do signature = sign("sha256", Buffer.concat([authData, sha256(clientDataJSON)]), credential.key);
		while (signature.length !== 70);
		if (behavior.corruptSignature) signature[signature.length - 1]! ^= 1;
		return {
			id: b64(credential.id),
			rawId: b64(credential.id),
			type: "public-key",
			clientExtensionResults: {},
			authenticatorAttachment: "platform",
			response: { clientDataJSON: b64(clientDataJSON), authenticatorData: b64(authData), signature: b64(signature), userHandle: credential.userHandle },
		};
	}
}

/** Builds a P-256 key from its private scalar. OpenSSL computes the point. */
function p256(d: Buffer): KeyObject {
	const oid = Buffer.from("06082a8648ce3d030107", "hex");
	const ec = Buffer.concat([Buffer.from([0x02, 0x01, 0x01, 0x04, 0x20]), d, Buffer.from([0xa0, oid.length]), oid]);
	return createPrivateKey({ key: Buffer.concat([Buffer.from([0x30, ec.length]), ec]), format: "der", type: "sec1" });
}

/** The current code of an otpauth:// URI. */
export function totp(uri: string, now: number, step = 0): string {
	const params = new URL(uri).searchParams;
	const digits = Number(params.get("digits") ?? 6);
	const period = Number(params.get("period") ?? 30);
	const counter = Buffer.alloc(8);
	counter.writeBigUInt64BE(BigInt(Math.floor(now / 1000 / period) + step));
	const mac = createHmac("sha1", base32(params.get("secret")!)).update(counter).digest();
	const at = mac.at(-1)! & 15;
	return String((mac.readUInt32BE(at) & 0x7fffffff) % 10 ** digits).padStart(digits, "0");
}

function base32(text: string): Buffer {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
	const bits = [...text.replace(/=+$/, "")].map((c) => alphabet.indexOf(c).toString(2).padStart(5, "0")).join("");
	return Buffer.from((bits.match(/.{8}/g) ?? []).map((byte) => Number.parseInt(byte, 2)));
}
