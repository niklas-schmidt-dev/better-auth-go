import { createPrivateKey, generateKeyPairSync } from "node:crypto";
import { exportJWK, type JWTPayload, SignJWT } from "jose";

// One key pair for the whole run, so that servers that cache key sets across
// scenarios keep working.
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
export const signingKey = createPrivateKey(privateKey.export({ type: "pkcs8", format: "pem" }));
const kid = "world-key";

export const keySet = async () => ({ keys: [{ ...(await exportJWK(publicKey)), kid, alg: "RS256", use: "sig" }] });

export function signToken(claims: JWTPayload, header: Record<string, unknown> = {}): Promise<string> {
	return new SignJWT(claims).setProtectedHeader({ alg: "RS256", kid, typ: "JWT", ...header }).sign(signingKey);
}
