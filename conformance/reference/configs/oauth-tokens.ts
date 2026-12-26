import { APIError } from "better-auth/api";
import { oauthProvider } from "@better-auth/oauth-provider";
import { jwt } from "better-auth/plugins";
import { type Configure, sendResetPassword, withPlugins } from "./base.ts";

const pages = { loginPage: "/login", consentPage: "/consent" };
const open = { allowDynamicClientRegistration: true, allowUnauthenticatedClientRegistration: true, enforcePerClientResources: false, clientPrivileges: async () => true };
const scopes = ["openid", "profile", "email", "offline_access", "items:read", "items:write"];
const api = "https://api.example.com";
const files = "https://files.example.com";

/** The token side of the OAuth provider. */
export const oauthTokens: Record<string, Configure> = {
	"oauth-nonces": withPlugins(() => [
		jwt(),
		oauthProvider({ ...pages, ...open, scopes, resources: [{ identifier: api, dpopBoundAccessTokensRequired: true }], dpop: { nonce: { required: true, expiresIn: 60 } } } as any),
	]),
	"oauth-grants": withPlugins(
		(env) => [
			jwt(),
			oauthProvider({
				...pages,
				...open,
				scopes,
				resources: [api],
				revocableJwtAccessTokens: true,
				onTokenRevoked: async ({ type, reason, userId, grantId, jti, expiresAt }: any) =>
					env.send("token-revoked", { type, reason, user: !!userId, grant: !!grantId, token: !!jti, seconds: Math.round((expiresAt.getTime() - Date.now()) / 100_000) }),
				beforeTokenIssuance: async ({ grantType, scopes, user, client, grantId, acr }: any) => {
					env.send("before-issue", { grantType, scopes, user: !!user, grant: !!grantId, acr: acr ?? "" });
					if (client.name === "Refused") throw new APIError("FORBIDDEN", { error: "access_denied", error_description: "not for this client" });
				},
				customTokenResponseFields: ({ grantType }: any) => ({ issued_by: grantType, access_token: "forged", id_token: "forged", expires_in: 1 }),
			} as any),
		],
		(env) => ({ emailAndPassword: { enabled: true, revokeSessionsOnPasswordReset: true, sendResetPassword: sendResetPassword(env) } }),
	),
	"oauth-formats": withPlugins(() => [
		jwt({ jwks: { keyPairConfig: { alg: "EdDSA" }, keyPairConfigs: [{ alg: "EdDSA" }, { alg: "ES256" }] } } as any),
		oauthProvider({
			...pages,
			...open,
			scopes,
			resources: [api, { identifier: files, accessTokenFormat: "opaque", customClaims: { tier: "files", act: "forged" } }],
			accessTokenExpiresIn: async ({ grantType, scopes }: any) => (grantType === "refresh_token" ? 120 : scopes.includes("items:write") ? 7200 : scopes.includes("items:read") ? 0 : 600.7),
			accessTokenMaxExpiresIn: 5400,
			m2mAccessTokenExpiresIn: 300,
			accessTokenSubject: "pairwise",
			pairwiseSecret: "pairwise-secret-0123456789-0123456789",
			refreshTokenReuseInterval: 30,
			customAccessTokenClaims: () => ({ reference_id: "forged", grant_id: "own", tenant: "t1" }),
			assertionAudience: "issuer-or-endpoint",
		} as any),
	]),
};
