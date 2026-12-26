import { createHash } from "node:crypto";
import type { Handler } from "./index.ts";

/** A password that Have I Been Pwned knows. */
export const pwnedPassword = "password123456";
const pwned = createHash("sha1").update(pwnedPassword).digest("hex").toUpperCase();

export const pwnedPasswords: Handler = ({ url }) => {
	const suffixes = ["0018A45C4D1DEF81644B54AB7F969B88D65:3", "00D4F6E8FA6EECAD2A3AA415EEC418D38EC:2"];
	if (url.pathname === `/range/${pwned.slice(0, 5)}`) suffixes.push(`${pwned.slice(5)}:4711`);
	return { text: suffixes.join("\r\n") };
};

const verify: Handler = ({ body }) => {
	const response = body?.response as string | undefined;
	if (response === "valid-token") return { json: { success: true, score: 0.9, challenge_ts: "2026-01-01T00:00:00Z", hostname: "localhost" } };
	if (response === "low-score") return { json: { success: true, score: 0.1, hostname: "localhost" } };
	if (response === "outage") return { status: 503, json: { error: "unavailable" } };
	return { json: { success: false, "error-codes": ["invalid-input-response"] } };
};

export const captcha: [string, Handler][] = [
	["challenges.cloudflare.com", verify],
	["www.google.com", verify],
	["api.hcaptcha.com", verify],
	["api.captchafox.com", verify],
];
