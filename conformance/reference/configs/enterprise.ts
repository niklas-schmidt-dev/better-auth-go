import { cimd } from "@better-auth/cimd";
import { mcp, requireMcpAuth } from "@better-auth/mcp";
import { oauthDeviceAuthorization, oauthProvider } from "@better-auth/oauth-provider";
import { scim } from "@better-auth/scim";
import { sso } from "@better-auth/sso";
import { stripe } from "@better-auth/stripe";
import { createInsufficientScopeError } from "better-auth/oauth2";
import { jwt, organization } from "better-auth/plugins";
import Stripe from "stripe";
import { egressFetch } from "../environment.ts";
import { type Configure, type Environment, trustedOrigins, withPlugins } from "./base.ts";

const pages = { loginPage: "/login", consentPage: "/consent" };
const idpOrigins = [...trustedOrigins, "https://idp.example.com", "https://other-idp.example.com", "https://saml.example.com"];

const stripeClient = () => new Stripe("sk_test_key", { httpClient: Stripe.createFetchHttpClient(), maxNetworkRetries: 0, telemetry: false });
const plans = [
	{ name: "starter", priceId: "price_starter", annualDiscountPriceId: "price_starter_annual", limits: { projects: 3 } },
	{ name: "pro", lookupKey: "pro", limits: { projects: 20 }, freeTrial: { days: 14 } },
];
const subscriptionHooks = (env: Environment) => ({
	onSubscriptionComplete: async ({ subscription, plan }: any) => env.send("subscription-complete", { plan: plan.name, status: subscription.status }),
	onSubscriptionUpdate: async ({ subscription }: any) => env.send("subscription-update", { plan: subscription.plan, status: subscription.status }),
	onSubscriptionCancel: async ({ subscription }: any) => env.send("subscription-cancel", { plan: subscription.plan }),
	onSubscriptionDeleted: async ({ subscription }: any) => env.send("subscription-deleted", { plan: subscription.plan }),
});

/** An MCP server in the same process, which answers with what it knows about the
 * token. /mcp/tools needs a scope, and /mcp/admin finds out later that it does. */
export const mcpServer = (resource: string, more: Record<string, unknown> = {}) => ({
	id: "mcp-server",
	async onRequest(request: Request, context: any) {
		const { pathname } = new URL(request.url);
		if (!["/mcp", "/mcp/tools", "/mcp/admin"].includes(pathname)) return;
		const protect = requireMcpAuth(
			{ options: context.options, $context: Promise.resolve(context) } as any,
			async (_request, claims) => {
				if (pathname === "/mcp/admin") throw createInsufficientScopeError(["tools:admin"], "this tool is for administrators");
				return Response.json({ client: claims.azp, scope: claims.scope, user: typeof claims.sub });
			},
			{ resource, challengeScopes: ["tools:call"], requiredScopes: pathname === "/mcp/tools" ? ["tools:call"] : undefined, ...more },
		);
		return { response: await protect(request) };
	},
});

export const scimToken = "scim-token-0123456789abcdef0123456789abcdef";

export const enterprise: Record<string, Configure> = {
	"oauth-provider": withPlugins(() => [
		jwt(),
		oauthProvider({
			...pages,
			scopes: ["openid", "profile", "email", "offline_access", "items:read", "items:write"],
			allowDynamicClientRegistration: true,
			allowUnauthenticatedClientRegistration: true,
			resources: [{ identifier: "https://api.example.com", name: "API", allowedScopes: ["items:read", "items:write"] }],
			clientRegistrationDefaultResources: ["https://api.example.com"],
			customAccessTokenClaims: ({ user }: any) => ({ "https://example.com/tier": user ? "user" : "machine" }),
			customUserInfoClaims: ({ user }: any) => ({ nickname: user.name }),
			customIdTokenClaims: () => ({ locale: "en" }),
			signup: { page: "/register" },
			allowPublicClientPrelogin: true,
			allowClientKeyRotation: true,
			clientPrivileges: async ({ user }: any) => user?.email !== "eve@example.com",
			rateLimit: {},
		} as any),
	]),
	"oauth-provider-strict": withPlugins(() => [
		jwt({ disableSettingJwtHeader: true }),
		oauthProvider({ ...pages, accessTokenExpiresIn: 60, codeExpiresIn: 30, idTokenExpiresIn: 120, refreshTokenExpiresIn: 600, refreshTokenReuseInterval: 20, storeTokens: "hashed", prefix: { opaqueAccessToken: "at_", refreshToken: "rt_", clientSecret: "cs_" }, pairwiseSecret: "pairwise-secret-0123456789-0123456789" } as any),
	]),
	"oauth-device": withPlugins((env) => [
		jwt(),
		oauthProvider({ ...pages, scopes: ["openid", "profile", "email", "offline_access"], allowDynamicClientRegistration: true, allowUnauthenticatedClientRegistration: true } as any),
		oauthDeviceAuthorization({ verificationUri: "/activate", interval: "2s", onDeviceAuthRequest: async (clientId: string, scope: string) => env.send("device-request", { clientId, scope }) } as any),
	]),
	mcp: withPlugins(() => [
		jwt(),
		mcp({ ...pages, resource: "https://api.example.com/mcp", scopes: ["openid", "profile", "email", "offline_access", "tools:call"], allowDynamicClientRegistration: true, allowUnauthenticatedClientRegistration: true } as any),
		cimd({ fetchClientMetadataResource: egressFetch as any, metadataProfile: "mcp-2026-07-28" } as any),
		mcpServer("https://api.example.com/mcp") as any,
	]),
	// Documents are asked for every time, and all hooks are set.
	cimd: withPlugins((env) => [
		jwt(),
		oauthProvider({ ...pages, scopes: ["openid", "profile", "email", "offline_access", "items:read"] } as any),
		cimd({
			fetchClientMetadataResource: egressFetch as any,
			metadataRevalidationInterval: 0,
			metadataStaleIfError: "1h",
			metadataFetchPolicy: { minimumFetchInterval: 0, maximumFetchesPerMinute: 1000, maximumFetchesPerOriginPerMinute: 1000 },
			isMetadataDocumentUrlAllowed: (url: string) => new URL(url).hostname !== "blocked.example.net",
			isCrossOriginJwksUriAllowed: ({ jwksUri }: any) => new URL(jwksUri).hostname === "keys.example.org",
			onClientCreated: async ({ client, clientMetadataDocument }: any) => env.send("client-created", { clientId: client.clientId, name: clientMetadataDocument.client_name ?? "" }),
			onClientRefreshed: async ({ client, previousClient, clientMetadataDocument }: any) => env.send("client-refreshed", { clientId: client.clientId, name: clientMetadataDocument.client_name ?? "", before: previousClient.name ?? "" }),
		} as any),
	]),

	sso: withPlugins(
		(env) => [
			organization(),
			sso({ provisionUser: async ({ user, provider }: any) => env.send("sso-provision", { email: user.email, provider: provider.providerId }), organizationProvisioning: { defaultRole: "member" }, providersLimit: 3 } as any),
		],
		() => ({ trustedOrigins: idpOrigins }),
	),
	"sso-domain": withPlugins(() => [sso({ domainVerification: { enabled: true, tokenPrefix: "conformance" }, redirectURI: "/sso/callback", disableImplicitSignUp: true } as any)], () => ({ trustedOrigins: idpOrigins })),
	"sso-saml": withPlugins((env) => [sso({ saml: { enableSingleLogout: true, allowIdpInitiated: true, idpInitiatedCallbackUrl: "/from-idp" }, provisionUser: async ({ user }: any) => env.send("sso-provision", { email: user.email }) } as any)], () => ({ trustedOrigins: idpOrigins })),
	"sso-saml-closed": withPlugins(() => [sso({ disableImplicitSignUp: true } as any)], () => ({ trustedOrigins: idpOrigins })),
	"sso-saml-trusted": withPlugins(() => [sso({ trustEmailVerified: true } as any)], () => ({ trustedOrigins: idpOrigins })),
	"sso-saml-domain": withPlugins(() => [sso({ domainVerification: { enabled: true, tokenPrefix: "conformance" } } as any)], () => ({ trustedOrigins: idpOrigins })),
	"sso-saml-strict": withPlugins(() => [sso({ saml: { requireTimestamps: true, clockSkew: 1000 } } as any)], () => ({ trustedOrigins: idpOrigins })),

	scim: withPlugins((env) => [
		scim({
			projection: { reconcileUser: async (state: any) => env.send("scim-projection", { user: state.userId, active: state.active, sources: state.sources.length, grants: state.grants.length }) },
			connections: [
				{ id: "directory", credentials: [{ type: "bearer", id: "primary", token: scimToken }, { type: "bearer", id: "reader", token: `reader-${scimToken}`, scopes: ["scim.users.read", "scim.groups.read"] }] },
				{ id: "other", credentials: [{ type: "bearer", id: "primary", token: `other-${scimToken}` }] },
			],
		} as any),
	]),
	// Groups become roles, and the external id says whom a User is linked to.
	"scim-access": withPlugins((env) => [
		scim({
			compatibility: { microsoftEntra: { acceptLegacyGroupSchema: true } },
			connections: [
				{ id: "okta", provisioningDomainId: "acme", credentials: [{ type: "bearer", id: "primary", token: scimToken }] },
				{ id: "entra", provisioningDomainId: "acme", credentials: [{ type: "bearer", id: "primary", token: `entra-${scimToken}` }] },
			],
			authentication: {
				verifyBearerToken: async ({ token }: any) => {
					if (token === "tenant-token") return { connection: { id: "tenant", provisioningDomainId: "tenant-domain" }, credentialId: "client", scopes: ["scim.users.read", "scim.users.write"] };
					if (token === "okta-token") return { connectionId: "okta", credentialId: "client", scopes: ["scim.users.read"] };
					if (token === "foreign-token") return { connection: { id: "okta", provisioningDomainId: "elsewhere" }, credentialId: "client", scopes: ["scim.users.read"] };
					if (token === "expired-token") return { connectionId: "okta", credentialId: "client", scopes: ["scim.users.read"], expiresAt: new Date(0) };
					return null;
				},
			},
			identity: {
				resolveUser: async ({ resource }: any) => {
					const [, profile, userId] = /^(manage|preserve):(.+)$/.exec(resource.externalId ?? "") ?? [];
					return userId ? { action: "link", userId, profile } : { action: "create" };
				},
				reconcileUser: async (state: any) => env.send("scim-lifecycle", { user: state.userId, active: state.active, managed: state.profileSourceId !== undefined, sources: state.sources.map((s: any) => s.active).sort() }),
			},
			projection: {
				roles: {
					map: ({ source }: any) => (source.displayName.startsWith("Admin") ? ["admin", " admin ", "ghost"] : [source.externalId ?? "member"]),
					exists: ({ role }: any) => role !== "ghost",
				},
				reconcileUser: async (state: any) => env.send("scim-projection", { user: state.userId, domain: state.provisioningDomainId, active: state.active, grants: state.grants.map((g: any) => `${g.role} of ${g.source.displayName}`).sort() }),
			},
		} as any),
	]),
	"scim-managed": withPlugins(() => [scim({ connections: [], managedConnections: { credentialHashSecret: "managed-secret-0123456789-0123456789", maxActiveCredentials: 2 } } as any)]),

	stripe: withPlugins((env) => [
		stripe({ stripeClient: stripeClient(), stripeWebhookSecret: "whsec_test", createCustomerOnSignUp: true, onCustomerCreate: async ({ user, stripeCustomer }: any) => env.send("stripe-customer", { email: user.email, customer: stripeCustomer.id }), onEvent: async (event: any) => env.send("stripe-event", { event: event.type }), subscription: { enabled: true, plans, ...subscriptionHooks(env) } } as any),
	]),
	"stripe-organization": withPlugins((env) => [
		organization(),
		stripe({
			stripeClient: stripeClient(),
			stripeWebhookSecret: "whsec_test",
			organization: { enabled: true },
			subscription: { enabled: true, plans: [...plans, { name: "team", priceId: "price_team", seatPriceId: "price_seat" }], authorizeReference: async ({ user, action }: any) => user.email !== "eve@example.com" || action === "list-subscription", ...subscriptionHooks(env) },
		} as any),
	]),
};
