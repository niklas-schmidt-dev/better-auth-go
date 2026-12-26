import type { BetterAuthOptions } from "better-auth";
import { socialProviders as all } from "better-auth/social-providers";

const special: Record<string, Record<string, unknown>> = {
	cognito: { domain: "tenant.auth.us-east-1.amazoncognito.com", region: "us-east-1", userPoolId: "us-east-1_pool" },
	microsoft: { tenantId: "common" },
	tiktok: { clientId: undefined, clientKey: "tiktok-id" },
	paypal: { environment: "live" },
};

/** Every built-in provider with "<id>-id" and "<id>-secret". */
export const socialProviders = Object.fromEntries(
	Object.keys(all).map((id) => [id, { clientId: `${id}-id`, clientSecret: `${id}-secret`, ...special[id] }]),
) as BetterAuthOptions["socialProviders"];
