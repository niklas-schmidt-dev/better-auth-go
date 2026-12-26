import { getOAuthProviderApi, oauthProvider } from "@better-auth/oauth-provider";
import { APIError, createAuthEndpoint, sessionMiddleware } from "better-auth/api";
import { jwt } from "better-auth/plugins";
import * as z from "zod";
import { type Configure, withPlugins } from "./base.ts";

const pages = { loginPage: "/login", consentPage: "/consent" };
const open = { allowDynamicClientRegistration: true, allowUnauthenticatedClientRegistration: true };

/** An endpoint that issues codes without a redirect, for the user of the session. */
const codes = {
	id: "codes",
	endpoints: {
		issueCode: createAuthEndpoint("/codes/issue", { method: "POST", use: [sessionMiddleware], body: z.record(z.string(), z.any()) }, async (ctx) => {
			const provider = getOAuthProviderApi(ctx, ctx.context.getPlugin("oauth-provider")!.options);
			const issued = await provider.issueAuthorizationCode({ query: ctx.body, session: ctx.context.session, amr: ["pwd"], serverContext: { row: "row-1" } });
			return ctx.json({ code: issued.code, redirectURL: issued.redirectURL ?? "" });
		}),
		checkCode: createAuthEndpoint("/codes/check", { method: "POST", body: z.record(z.string(), z.any()) }, async (ctx) => {
			const provider = getOAuthProviderApi(ctx, ctx.context.getPlugin("oauth-provider")!.options);
			const { query, client } = await provider.validateAuthorizationRequest({ query: ctx.body });
			return ctx.json({ scope: query.scope, client: client.clientId });
		}),
	},
};

/** The authorization side of the OAuth provider. */
export const oauthAuthorize: Record<string, Configure> = {
	"oauth-par": withPlugins((env) => [
		jwt(),
		oauthProvider({
			...pages,
			...open,
			scopes: ["openid", "profile", "email", "offline_access"],
			clientRegistrationDefaultScopes: ["openid", "profile"],
			clientRegistrationAllowedScopes: ["email", "offline_access"],
			clientRegistrationClientSecretExpiration: "30d",
			pushedAuthorizationRequests: { enabled: true, expiresIn: 90 },
			requestUriResolver: async ({ requestUri, clientId }: any) =>
				requestUri === "urn:app:hosted" ? { response_type: "code", client_id: clientId, redirect_uri: "https://client.example.com/callback", scope: "openid", state: "hosted", request_uri: requestUri, code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", code_challenge_method: "S256" } : null,
			beforeAuthorization: async ({ query, session, pushed }: any) => {
				if (!query.policy) return;
				env.send("policy", { policy: query.policy, pushed, session: !!session, secret: "client_secret" in query, reference: "request_uri" in query });
				if (query.policy === "refuse") throw new APIError("FORBIDDEN", { error: "access_denied", error_description: "not from here" });
				if (query.policy === "elsewhere") throw new APIError("FOUND", undefined, { location: "https://app.example.com/step-up" });
				if (query.policy === "recent" && session && Date.now() - new Date(session.session.createdAt).getTime() > 60_000) return { prompt: "login" };
			},
			authenticationContext: {
				acrValuesSupported: ["0", "high"],
				resolve: async ({ user, requestedAcrValues, amr }: any) => {
					env.send("authentication-context", { requested: requestedAcrValues, amr: amr ?? [] });
					return user.email === "ada@example.com" ? { acr: "high", amr: ["pwd", "otp"] } : undefined;
				},
			},
			customTokenResponseFields: ({ verificationValue }: any) => (verificationValue?.serverContext ? { row: verificationValue.serverContext.row } : {}),
		} as any),
		codes as any,
	]),
	"oauth-par-required": withPlugins(() => [
		jwt(),
		oauthProvider({ ...pages, ...open, scopes: ["openid", "profile", "email", "offline_access"], requireOpenId: true, pushedAuthorizationRequests: { enabled: true, required: true } } as any),
	]),
	"oauth-consent": withPlugins((env) => [
		jwt(),
		oauthProvider({
			...pages,
			...open,
			scopes: ["openid", "profile", "email", "offline_access"],
			resources: ["https://api.example.com", "https://files.example.com"],
			enforcePerClientResources: false,
			postLogin: {
				page: "/organization",
				shouldRedirect: async ({ query, isContinuation }: any) => query.get("choose") === "1" && !isContinuation,
				consentReferenceId: async ({ query, consent, scopes }: any) => {
					env.send("reference", { organization: query.getAll("organization"), scopes, chosen: consent ? (consent.referenceId ?? "") : "no consent" });
					const id = consent?.referenceId ?? query.get("organization") ?? undefined;
					if (id === "foreign") throw new APIError("FORBIDDEN", { error: "access_denied", error_description: "not a member" });
					return id;
				},
			},
		} as any),
	]),
	"oauth-frontchannel": (env) => {
		let clients = 0;
		const provider = {
			...pages,
			...open,
			// Some databases return the clients of a session, and so the frames, in the order of the ids.
			generateClientId: () => `client-${++clients}`,
			scopes: ["openid", "profile", "email", "offline_access"],
			pairwiseSecret: "pairwise-secret-0123456789-0123456789",
			clientRegistrationEnableEndSession: async ({ client }: any) => client.client_name !== "Untrusted",
		};
		return withPlugins(() => [jwt(), oauthProvider(provider as any)])(env);
	},
};
