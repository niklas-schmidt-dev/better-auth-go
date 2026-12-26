import { socialProviders } from "better-auth/social-providers";
import { canonical, type Json } from "./describe.ts";

// Enough configuration for every provider to build an authorization URL.
const config = {
	clientId: "client-id",
	clientSecret: "client-secret",
	clientKey: "client-key",
	tenantId: "common",
	domain: "tenant.auth.us-east-1.amazoncognito.com",
	region: "us-east-1",
	userPoolId: "us-east-1_pool",
	issuer: "https://issuer.example.com",
	environment: "production",
};

export async function describeProviders(): Promise<Record<string, Json>> {
	const out: Record<string, Json> = {};
	for (const [id, create] of Object.entries<any>(socialProviders).sort(([a], [b]) => (a < b ? -1 : 1))) {
		const provider = create(config);
		let authorization: Json = null;
		try {
			const result = await provider.createAuthorizationURL({
				state: "state",
				codeVerifier: "verifier-verifier-verifier-verifier-verifier",
				redirectURI: "https://auth.example.com/callback",
			});
			const url: URL = result instanceof URL ? result : result.url;
			authorization = { endpoint: `${url.origin}${url.pathname}`, params: Object.fromEntries([...url.searchParams].sort()) };
		} catch (error) {
			authorization = { error: (error as Error).message };
		}
		out[id] = canonical({
			id: provider.id,
			name: provider.name,
			authorization,
			refreshesTokens: provider.refreshAccessToken ? true : undefined,
			verifiesIdToken: provider.verifyIdToken || provider.idToken ? true : undefined,
			revokesTokens: provider.revokeToken ? true : undefined,
			issuer: typeof provider.issuer === "string" ? provider.issuer : undefined,
		});
	}
	return out;
}
