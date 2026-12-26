import * as p from "better-auth/plugins";
import { type Configure, withPlugins } from "./base.ts";

const google = { google: { clientId: "google-id", clientSecret: "google-secret" } };
const client = { clientId: "client", clientSecret: "secret" };
const idp = "https://idp.example.com";

/** Further options of the plugins for tokens and external sign-in. */
export const tokens: Record<string, Configure> = {
	// No RSA key: the length of its JSON varies, and with it that of the stored text.
	"jwt-session-cache": withPlugins(
		() => [p.jwt({ sessionCookieCache: true, jwks: { keyPairConfig: { alg: "ES256" }, keyPairConfigs: [{ alg: "EdDSA", crv: "Ed25519" }] } })],
		() => ({ session: { cookieCache: { enabled: true, strategy: "jwt", maxAge: 60 } } }),
	),

	"generic-oauth-helpers": withPlugins(() => [
		p.genericOAuth({
			config: [
				p.gumroad(client),
				p.hubspot(client),
				p.line({ ...client, providerId: "line-jp" }),
				p.patreon(client),
				p.slack(client),
				p.yandex(client),
				p.microsoftEntraId({ ...client, tenantId: "12345678-1234-1234-1234-123456789012" }),
				p.okta({ ...client, issuer: `${idp}/` }),
				p.auth0({ ...client, domain: "idp.example.com" }),
				p.keycloak({ ...client, issuer: "https://other-idp.example.com" }),
			],
		}),
	]),
	"generic-oauth-options": withPlugins(() => [
		p.genericOAuth({
			config: [
				{
					...client,
					providerId: "portal",
					name: "Portal",
					discoveryUrl: `${idp}/.well-known/openid-configuration`,
					allowIdpInitiated: true,
					requireEmailVerification: true,
					accessTokenExpiresIn: 60,
					refreshTokenParams: (ctx) => ({ audience: ctx?.headers?.get("x-org") ?? "none", grant_type: "password" }),
					authorizationHeaders: { "X-Staging": "token" },
					tokenUrlParams: { extra: "1", code: "ignored" },
					authorizationUrlParams: { audience: "api", nonce: "ignored", state: "ignored" },
				},
				{
					...client,
					providerId: "plain",
					authorizationUrl: `${idp}/authorize?tenant=a%20b`,
					tokenUrl: `${idp}/token`,
					userInfoUrl: `${idp}/userinfo`,
					pkce: false,
					disableImplicitSignUp: true,
					tokenEndpointAuth: { method: "client_secret_basic" },
					accountSubject: ({ profile }) => String(profile.preferred_username ?? ""),
				},
				{ ...client, providerId: "strict", discoveryUrl: `${idp}/.well-known/openid-configuration`, disableIdTokenNonceBinding: true, postLogoutRedirectURI: "/signed-out", endSessionEndpoint: `${idp}/logout?x=1` },
				{ ...client, providerId: "late", discoveryUrl: "https://late-idp.example.com/.well-known/openid-configuration" },
				{ providerId: "empty", clientId: "client" },
			],
		}),
	]),

	"oauth-proxy-shared-secret": withPlugins(() => [p.oAuthProxy({ productionURL: "https://auth.example.com", secret: "proxy-secret-0123456789-0123456789-0123456789", maxAge: 30 })], () => ({
		socialProviders: google,
		baseURL: { allowedHosts: ["localhost:3000", "auth.example.com"], fallback: "http://localhost:3000", protocol: "auto" },
		trustedOrigins: ["https://app.example.com", "http://localhost:3000", "https://auth.example.com"],
		account: { storeStateStrategy: "cookie", accountLinking: { allowDifferentEmails: true } },
	})),
	"one-tap-domain": withPlugins(() => [p.oneTap({ clientId: "tap-id" })], () => ({ socialProviders: { google: { ...google.google, hd: "company.example.com", overrideUserInfoOnSignIn: true } } })),
	"one-tap-alone": withPlugins(() => [p.oneTap({ clientId: "tap-id", disableSignUp: true })]),

	"siwe-email": withPlugins((env) => [
		p.siwe({
			domain: "localhost:3000",
			anonymous: false,
			emailDomainName: "wallets.example.com",
			getNonce: async () => "a1b2c3d4e5f6g7h8",
			verifyMessage: async (input) => {
				env.send("siwe-verify", input as any);
				return input.signature === "valid";
			},
		}),
	]),
	"device-authorization-codes": withPlugins(() => [
		p.deviceAuthorization({ expiresIn: "90s", interval: "3s", deviceCodeLength: 60, userCodeLength: 6, verificationUri: "https://app.example.com/activate?lang=en" }),
		p.bearer(),
	]),
};
