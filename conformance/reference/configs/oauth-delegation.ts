import { APIError } from "better-auth/api";
import { ciba } from "@better-auth/ciba";
import { cimd } from "@better-auth/cimd";
import { mcp } from "@better-auth/mcp";
import { oauthProvider, oauthTokenExchange } from "@better-auth/oauth-provider";
import { jwt } from "better-auth/plugins";
import { egressFetch } from "../environment.ts";
import { type Configure, type Environment, withPlugins } from "./base.ts";
import { mcpServer } from "./enterprise.ts";

const pages = { loginPage: "/login", consentPage: "/consent" };
const open = { allowDynamicClientRegistration: true, allowUnauthenticatedClientRegistration: true, clientPrivileges: async () => true };
const scopes = ["openid", "profile", "email", "offline_access", "items:read", "items:write"];
const api = "https://api.example.com";
const files = "https://files.example.com";
const tools = "https://tools.example.com";
const strong = "urn:example:acr:strong";

const notify = (env: Environment) => async ({ user, expiresAt, ...rest }: any) => env.send("ciba-request", { to: user.email, expiresAt: expiresAt.toISOString(), ...rest });
const payment = { validate: (detail: any) => Object.keys(detail).every((name) => ["type", "actions", "locations", "amount"].includes(name)) };

/** Exchanges tokens. The metadata of a client says who may act for its users. */
const exchange = (provider: Record<string, unknown> = {}, options: Record<string, unknown> = {}) =>
	withPlugins((env) => [
		...(provider.disableJwtPlugin ? [] : [jwt()]),
		oauthProvider({
			...pages,
			...open,
			scopes,
			resources: [{ identifier: tools, accessTokenTtl: 60 }, api, files],
			customAccessTokenClaims: ({ metadata }: any) => (metadata?.may_act ? { may_act: metadata.may_act } : {}),
			...provider,
		} as any),
		oauthTokenExchange({
			allowExchange: async ({ client, user, subjectToken, resources, scopes, actor, act }: any) => {
				env.send("exchange", { client: client.name, user: user.email, issuedTo: subjectToken.client_id, resources, scopes, actor: actor ? (actor.user?.email ?? "service") : "", act: act ?? null });
				return client.name !== "Refused";
			},
			delegation: { maxDepth: 2, actorClaims: () => ({ level: "high", sub: "forged", iss: "https://evil.example.com" }) },
			publicClients: "dpop-bound",
			...options,
		} as any),
	]);

/** Tokens for somebody else: approved from afar, exchanged, or for an MCP server. */
export const oauthDelegation: Record<string, Configure> = {
	ciba: withPlugins((env) => [
		jwt(),
		oauthProvider({
			...pages,
			...open,
			scopes,
			enforcePerClientResources: false,
			resources: [api, files, { identifier: tools, allowedScopes: ["items:read"] }],
			authenticationContext: {
				acrValuesSupported: ["0", strong],
				resolve: async ({ requestedAcrValues }: any) => (requestedAcrValues?.includes(strong) ? { acr: strong, amr: ["pwd", "otp"] } : undefined),
			},
		} as any),
		ciba({
			resultPage: "/ciba",
			deliveryModes: ["poll", "ping"],
			sendNotification: notify(env),
			resolveActor: async ({ client }: any) => {
				if (client.name === "Agent") return { sub: client.clientId, sub_profile: "service", version: 2 };
				if (client.name === "Nameless") return { sub: "" };
				if (client.name === "Stranger") throw new APIError("FORBIDDEN", { error: "access_denied", error_description: "unknown agent" });
			},
			authorizationDetailsTypes: { account: { validate: () => true }, payment },
		} as any),
	]),
	"ciba-own-page": withPlugins((env) => [
		jwt(),
		oauthProvider({ ...pages, ...open, scopes, resources: [api], enforcePerClientResources: false } as any),
		ciba({
			approvalPage: "/approve?ciba_request_id=stale&from=mail",
			expiresIn: 60,
			interval: 2,
			sendNotification: notify(env),
			resolveUser: async ({ loginHint, client }: any, ctx: any) => (await ctx.context.internalAdapter.findUserByEmail(`${loginHint}@example.com`))?.user ?? null,
		} as any),
	]),
	// Clients describe themselves in documents, of which few may be fetched.
	"ciba-documents": withPlugins(() => [
		jwt(),
		oauthProvider({ ...pages, scopes, pushedAuthorizationRequests: { enabled: true }, clientRegistrationEnableEndSession: true } as any),
		ciba({ approvalPage: false, sendNotification: async () => {}, authorizationDetailsTypes: { payment } } as any),
		cimd({
			fetchClientMetadataResource: egressFetch as any,
			metadataRevalidationInterval: 0,
			metadataFetchPolicy: { minimumFetchInterval: 0, maximumFetchesPerMinute: 4, maximumFetchesPerOriginPerMinute: 3 },
			isMetadataDocumentUrlAllowed: (url: string) => new URL(url).hostname !== "blocked.example.net",
		} as any),
	]),
	"oauth-exchange": exchange(),
	"oauth-exchange-pairwise": exchange({ pairwiseSecret: "pairwise-secret-0123456789-0123456789", accessTokenSubject: "pairwise" }),
	"oauth-exchange-opaque": exchange({ disableJwtPlugin: true }, { delegation: { maxDepth: 1 }, publicClients: false }),
	// Tokens that mean nothing outside of the server, and nonces for proofs.
	"mcp-records": withPlugins(() => {
		const resource = "https://api.example.com/mcp";
		return [
			jwt({ jwt: { issuer: "https://id.example.com/tenant/" } } as any),
			mcp({
				...pages,
				...open,
				resource,
				resources: [{ identifier: resource, accessTokenFormat: "opaque" }],
				scopes: [...scopes, "tools:call"],
				pairwiseSecret: "pairwise-secret-0123456789-0123456789",
				dpop: { nonce: { required: true } },
			} as any),
			mcpServer(resource, { dpop: { nonce: { required: true } } }) as any,
		];
	}),
};
