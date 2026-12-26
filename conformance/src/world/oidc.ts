import { createHash } from "node:crypto";
import type { WorldRequest, WorldResponse } from "./index.ts";
import { keySet, signToken } from "./keys.ts";

type Grant = { clientId: string; redirectURI: string; challenge?: string; method?: string; nonce?: string; scope: string; claims: Record<string, unknown> };
type Fault = "token" | "userinfo" | "discovery" | "jwks";

export const defaultClaims = {
	sub: "idp-user-1",
	email: "idp.user@example.com",
	email_verified: true,
	name: "Idp User",
	given_name: "Idp",
	family_name: "User",
	picture: "https://idp.example.com/avatar.png",
	preferred_username: "idpuser",
};

/** What only some providers do. */
export type Abilities = {
	/** Takes pushed authorization requests (RFC 9126), or takes no others. */
	push?: "offered" | "required";
	/** Wants DPoP proofs with a nonce of its own at the token endpoint and the one
	 * for pushed requests (RFC 9449). */
	bound?: boolean;
};

/** An OpenID Connect provider. Codes and tokens are counted, not random, so
 * that both runs of a scenario see the same ones. */
export class IdentityProvider {
	readonly host: string;
	private readonly now: () => number;
	/** The person who signs in next. */
	claims: Record<string, unknown> = { ...defaultClaims };
	/** Claims for the ID token when they should differ from userinfo. */
	idTokenClaims: Record<string, unknown> = {};
	expiresIn: number | undefined = 3600;
	refreshable = true;
	fail = new Map<Fault, { status: number; body: unknown }>();
	private counter = 0;
	private readonly codes = new Map<string, Grant>();
	private readonly access = new Map<string, Record<string, unknown>>();
	private readonly refresh = new Map<string, Grant>();
	private readonly pushed = new Map<string, URLSearchParams>();
	private readonly abilities: Abilities;
	/** token_type of the next tokens. A provider with bound tokens calls them DPoP. */
	tokenType: string;
	/** Answers the next pushed request instead of the endpoint. */
	pushAnswer: WorldResponse;

	constructor(host: string, now: () => number, abilities: Abilities = {}) {
		this.host = host;
		this.now = now;
		this.abilities = abilities;
		this.tokenType = abilities.bound ? "DPoP" : "Bearer";
	}

	/** The parameters of an authorization request, which may have been pushed. */
	private request(authorizationURL: string): URLSearchParams {
		const params = new URL(authorizationURL).searchParams;
		return this.pushed.get(params.get("request_uri") ?? "") ?? params;
	}

	/** Refuses a request without a proof that has the nonce of this provider. */
	private demandProof(request: WorldRequest): WorldResponse {
		if (!this.abilities.bound) return undefined;
		const nonce = `nonce of ${this.host}`.replaceAll(" ", "-");
		const claims = JSON.parse(Buffer.from(request.headers.dpop?.split(".")[1] ?? "", "base64url").toString() || "{}");
		return claims.nonce === nonce ? undefined : { status: 400, headers: { "DPoP-Nonce": nonce }, json: { error: "use_dpop_nonce", error_description: "Authorization server requires nonce in DPoP proof" } };
	}

	get issuer() {
		return `https://${this.host}`;
	}

	/** The person approves: returns the URL the provider redirects to. */
	approve(authorizationURL: string, extra: Record<string, string> = {}): string {
		const params = this.request(authorizationURL);
		const code = `code-${++this.counter}`;
		this.codes.set(code, {
			clientId: params.get("client_id") ?? params.get("client_key") ?? params.get("appid") ?? "",
			redirectURI: params.get("redirect_uri")!,
			challenge: params.get("code_challenge") ?? undefined,
			method: params.get("code_challenge_method") ?? undefined,
			nonce: params.get("nonce") ?? undefined,
			scope: params.get("scope") ?? "",
			claims: { ...this.claims },
		});
		return this.back(params, { code, ...extra });
	}

	deny(authorizationURL: string, error = "access_denied", description?: string): string {
		return this.back(this.request(authorizationURL), { error, ...(description ? { error_description: description } : {}) });
	}

	private back(params: URLSearchParams, values: Record<string, string>): string {
		const url = new URL(params.get("redirect_uri")!);
		for (const [key, value] of Object.entries(values)) url.searchParams.set(key, value);
		const state = params.get("state");
		if (state !== null) url.searchParams.set("state", state);
		return url.toString();
	}

	/** Issues tokens for a code or refresh token, as the token endpoint does. */
	async exchange(form: Record<string, any>, issuer = this.issuer, idToken: Record<string, unknown> = {}): Promise<WorldResponse> {
		const failure = this.fail.get("token");
		if (failure) return { status: failure.status, json: failure.body };
		let grant: Grant | undefined;
		if (form.grant_type === "refresh_token") grant = this.refresh.get(form.refresh_token);
		else {
			grant = this.codes.get(form.code);
			this.codes.delete(form.code);
			if (grant?.challenge) {
				const actual = grant.method === "plain" ? form.code_verifier : createHash("sha256").update(form.code_verifier ?? "").digest("base64url");
				if (actual !== grant.challenge) return { status: 400, json: { error: "invalid_grant", error_description: "PKCE verification failed" } };
			}
			if (grant && form.redirect_uri !== undefined && form.redirect_uri !== grant.redirectURI) return { status: 400, json: { error: "invalid_grant", error_description: "redirect_uri mismatch" } };
		}
		if (!grant) return { status: 400, json: { error: "invalid_grant" } };
		const n = ++this.counter;
		const accessToken = `access-token-${n}`;
		this.access.set(accessToken, grant.claims);
		const refreshToken = `refresh-token-${n}`;
		this.refresh.set(refreshToken, grant);
		return {
			json: {
				access_token: accessToken,
				token_type: this.tokenType,
				...(this.expiresIn === undefined ? {} : { expires_in: this.expiresIn }),
				...(this.refreshable ? { refresh_token: refreshToken } : {}),
				scope: grant.scope,
				id_token: await this.idToken(grant.clientId, { nonce: grant.nonce, ...grant.claims, ...idToken }, issuer),
			},
		};
	}

	/** An ID token as a native SDK would obtain it. */
	idToken(audience: string, claims: Record<string, unknown> = this.claims, issuer = this.issuer): Promise<string> {
		const now = Math.floor(this.now() / 1000);
		return signToken({ iss: issuer, aud: audience, iat: now, exp: now + 3600, ...claims, ...this.idTokenClaims });
	}

	/** The claims behind a bearer token. */
	identify(authorization: string | undefined): Record<string, unknown> | undefined {
		return this.access.get((authorization ?? "").replace(/^(bearer|token|dpop) /i, ""));
	}

	handle = async (request: WorldRequest): Promise<WorldResponse> => {
		const failure = (name: Fault) => {
			const f = this.fail.get(name);
			return f && { status: f.status, json: f.body };
		};
		switch (request.url.pathname) {
			case "/.well-known/openid-configuration":
				return (
					failure("discovery") ?? {
						cacheable: true,
						json: {
							issuer: this.issuer,
							authorization_endpoint: `${this.issuer}/authorize`,
							token_endpoint: `${this.issuer}/token`,
							userinfo_endpoint: `${this.issuer}/userinfo`,
							jwks_uri: `${this.issuer}/jwks`,
							response_types_supported: ["code"],
							subject_types_supported: ["public"],
							id_token_signing_alg_values_supported: ["RS256"],
							token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
							scopes_supported: ["openid", "email", "profile", "offline_access"],
							code_challenge_methods_supported: ["S256"],
							...(this.abilities.push ? { pushed_authorization_request_endpoint: `${this.issuer}/par` } : {}),
							...(this.abilities.push === "required" ? { require_pushed_authorization_requests: true } : {}),
							...(this.abilities.bound ? { dpop_signing_alg_values_supported: ["ES256"] } : {}),
						},
					}
				);
			case "/jwks":
				return failure("jwks") ?? { cacheable: true, json: await keySet() };
			case "/token":
				return this.demandProof(request) ?? this.exchange(request.body ?? {});
			case "/par": {
				if (!this.abilities.push) return undefined;
				const refusal = this.demandProof(request) ?? this.pushAnswer;
				if (refusal) return refusal;
				const uri = `urn:ietf:params:oauth:request_uri:pushed-${++this.counter}`;
				this.pushed.set(uri, new URLSearchParams(request.text));
				return { status: 201, json: { request_uri: uri, expires_in: 60 } };
			}
			case "/userinfo": {
				const [scheme] = (request.headers.authorization ?? "").split(" ");
				if (this.abilities.bound && scheme !== this.tokenType) return { status: 401, headers: { "WWW-Authenticate": `${this.tokenType} error="invalid_token"` }, json: { error: "invalid_token" } };
				const claims = this.identify(request.headers.authorization);
				return failure("userinfo") ?? (claims ? { json: claims } : { status: 401, json: { error: "invalid_token" } });
			}
		}
		return undefined;
	};
}
