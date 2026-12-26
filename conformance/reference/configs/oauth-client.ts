import { createPrivateKey, createPublicKey } from "node:crypto";
import { createPrivateKeyJwtClientAssertionGetter } from "@better-auth/core/oauth2";
import { createPlaceholderEmail } from "@better-auth/core/utils/email";
import { sso } from "@better-auth/sso";
import { APIError } from "better-auth/api";
import * as p from "better-auth/plugins";
import { type Configure, trustedOrigins, withPlugins } from "./base.ts";

const client = { clientId: "client", clientSecret: "secret" };
const push = "https://push-idp.example.com";
const bound = "https://bound-idp.example.com";
const discovery = (issuer: string) => `${issuer}/.well-known/openid-configuration`;

/** The key of both servers, for client assertions and DPoP proofs. */
const jwk = {
	kty: "EC",
	crv: "P-256",
	x: "IZEttP4uKANy8SK5hvFMRy8qdyEQ1kruQJig3q5j_-o",
	y: "Bbou2ChHZ83TPN6-GBhiXAO1d70MJeNsEaaoIX_DRdc",
	d: "uW9r3_6GR8wkJLgxIsvxz1mqejaTGIGXUUlqwCiMQoo",
};
const algorithm = { name: "ECDSA", namedCurve: "P-256" };
const keyPair = () => ({
	privateKey: createPrivateKey({ key: jwk, format: "jwk" }).toCryptoKey(algorithm, false, ["sign"]),
	publicKey: createPublicKey({ key: { ...jwk, d: undefined }, format: "jwk" } as any).toCryptoKey(algorithm, true, ["verify"]),
});
const assertion = (audience?: "issuer" | "token_endpoint") => ({
	method: "private_key_jwt" as const,
	getClientAssertion: createPrivateKeyJwtClientAssertionGetter({ privateKeyJwk: jwk, kid: "key-1", algorithm: "ES256", audience }),
});

/** Asks a person's directory, as an application would. */
const mapProfileToUser = (input: any) => {
	const subject: string = input.accountKey.accountId;
	if (subject === "refused") return { email: null };
	if (subject === "broken") throw new APIError("FORBIDDEN", { code: "NOT_IN_DIRECTORY", message: "directory unavailable" });
	if (subject === "invalid") return { email: "not an address" };
	if (subject === "renamed") return { email: "renamed@example.com", name: "Renamed", image: "https://app.example.com/renamed.png" };
	return input.providerUser.email ? {} : { email: createPlaceholderEmail({ identifier: subject, namespace: input.providerId }) };
};

/** The client side of OAuth: pushed requests, bound tokens, client assertions
 * and the profiles of employees. */
export const oauthClient: Record<string, Configure> = {
	"generic-oauth-par": withPlugins(() => [
		p.genericOAuth({
			config: [
				{ ...client, providerId: "required", discoveryUrl: discovery(push), scopes: ["openid", "email"], prompt: "consent", authorizationUrlParams: { audience: "api" }, authorizationHeaders: { "X-Staging": "token" } },
				{ ...client, providerId: "off", discoveryUrl: discovery(push), pushedAuthorizationRequest: false },
				{ ...client, providerId: "configured", authorizationUrl: `${push}/authorize?tenant=a%20b`, tokenUrl: `${push}/token`, userInfoUrl: `${push}/userinfo`, accountSubject: ({ profile }) => String(profile.sub), pushedAuthorizationRequest: true, pushedAuthorizationRequestUrl: `${push}/par`, authentication: "basic" },
				{ providerId: "assertion", clientId: "client", discoveryUrl: discovery(push), tokenEndpointAuth: assertion() },
				{ providerId: "endpoint-assertion", clientId: "client", discoveryUrl: discovery(push), tokenEndpointAuth: assertion("token_endpoint") },
				{ ...client, providerId: "no-endpoint", discoveryUrl: discovery("https://idp.example.com"), pushedAuthorizationRequest: true },
			],
		}),
	]),
	"generic-oauth-dpop": withPlugins(() => {
		const dpop = { keyPair: keyPair() as any };
		return [
			p.genericOAuth({
				config: [
					{ ...client, providerId: "bound", discoveryUrl: discovery(bound), scopes: ["email"], dpop },
					{ ...client, providerId: "pushed", discoveryUrl: discovery(bound), pushedAuthorizationRequest: true, dpop },
				],
			}),
		];
	}),
	"sso-mapping": withPlugins(
		(env) => [
			sso({
				mapProfileToUser,
				trustEmailVerified: true,
				resolvePrivateKey: async () => ({ privateKeyJwk: { ...jwk, alg: "ES256", kid: "key-1" } }),
				provisionUser: async ({ user, userInfo }: any) => env.send("sso-provision", { email: user.email, userInfo }),
				saml: { allowIdpInitiated: true },
			} as any),
		],
		() => ({ trustedOrigins: [...trustedOrigins, "https://idp.example.com", "https://saml.example.com"] }),
	),
};
