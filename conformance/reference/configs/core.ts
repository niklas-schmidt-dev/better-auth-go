import { redisStorage } from "@better-auth/redis-storage";
import { APIError, createAuthMiddleware } from "better-auth/api";
import { Redis } from "ioredis";
import { auth, type Configure, type Environment, sendResetPassword, sendVerificationEmail } from "./base.ts";
import { socialProviders } from "./social.ts";

const cookieCache =
	(strategy: "compact" | "jwt" | "jwe"): Configure =>
	(env) =>
		auth(env, {
			session: { cookieCache: { enabled: true, strategy, maxAge: 60 }, additionalFields: { theme: { type: "string", required: false }, internalNote: { type: "string", required: false, returned: false, defaultValue: "hidden" } } },
		});

const everythingAboutEmail = (env: Environment) => ({
	emailAndPassword: { enabled: true, sendResetPassword: sendResetPassword(env) },
	emailVerification: { sendVerificationEmail: sendVerificationEmail(env) },
	user: { changeEmail: { enabled: true }, deleteUser: { enabled: true } },
});

let redis: Redis | undefined;
export const secondaryStorage = (env: Environment) => {
	const [url, keyPrefix] = env.redis.split("#");
	redis ??= new Redis(url!);
	return redisStorage({ client: redis, keyPrefix: keyPrefix! });
};

export const core: Record<string, Configure> = {
	basic: (env) => auth(env, everythingAboutEmail(env)),

	"email-verification": (env) =>
		auth(env, {
			emailAndPassword: {
				enabled: true,
				requireEmailVerification: true,
				sendResetPassword: sendResetPassword(env),
				resetPasswordTokenExpiresIn: 600,
				revokeSessionsOnPasswordReset: true,
				onPasswordReset: async ({ user }) => env.send("password-was-reset", { to: user.email }),
				onExistingUserSignUp: async ({ user }) => env.send("existing-user-sign-up", { to: user.email }),
			},
			emailVerification: {
				sendVerificationEmail: sendVerificationEmail(env),
				sendOnSignUp: true,
				sendOnSignIn: true,
				autoSignInAfterVerification: true,
				expiresIn: 600,
				beforeEmailVerification: async (user) => env.send("before-email-verification", { to: user.email }),
				afterEmailVerification: async (user) => env.send("after-email-verification", { to: user.email }),
			},
			user: {
				changeEmail: { enabled: true, sendChangeEmailConfirmation: async ({ user, newEmail, url, token }) => env.send("change-email-confirmation", { to: user.email, newEmail, url, token }) },
				deleteUser: {
					enabled: true,
					sendDeleteAccountVerification: async ({ user, url, token }) => env.send("delete-account", { to: user.email, url, token }),
					beforeDelete: async (user) => env.send("before-delete", { to: user.email }),
					afterDelete: async (user) => env.send("after-delete", { to: user.email }),
					deleteTokenExpiresIn: 600,
				},
			},
		}),

	// The options that exclude those of "email-verification".
	"email-at-once": (env) =>
		auth(env, {
			emailAndPassword: {
				enabled: true,
				autoSignIn: false,
				customSyntheticUser: ({ coreFields, additionalFields, id }) => ({ ...coreFields, ...additionalFields, nickname: "set by hook", id }),
			},
			emailVerification: { sendVerificationEmail: sendVerificationEmail(env) },
			session: { cookieCache: { enabled: true } },
			user: {
				additionalFields: {
					nickname: { type: "string", required: false, input: false },
					invitedBy: { type: "string", required: false },
					score: { type: "number", required: false, input: false, defaultValue: 0 },
					note: { type: "string", required: false, returned: false },
				},
				changeEmail: { enabled: true, updateEmailWithoutVerification: true },
			},
			databaseHooks: { user: { create: { before: async (user) => ({ data: { ...user, nickname: "set by hook" } }) } } },
		}),

	restricted: (env) =>
		auth(env, {
			emailAndPassword: { enabled: true, disableSignUp: true },
			socialProviders: { google: { clientId: "google-id", clientSecret: "google-secret", disableSignUp: true }, github: { clientId: "github-id", clientSecret: "github-secret", disableImplicitSignUp: true } },
			account: { accountLinking: { enabled: false } },
			disabledPaths: ["/list-sessions", "/ok"],
			trustedOrigins: [],
			// Without this the production error page is a redirect.
			onAPIError: { customizeDefaultErrorPage: {} },
		}),

	"no-password": (env) => auth(env, { emailAndPassword: { enabled: false } }),

	"password-rules": (env) => auth(env, { emailAndPassword: { enabled: true, autoSignIn: false, minPasswordLength: 10, maxPasswordLength: 20 } }),

	"cookie-cache-compact": cookieCache("compact"),
	"cookie-cache-jwt": cookieCache("jwt"),
	"cookie-cache-jwe": cookieCache("jwe"),

	sessions: (env) =>
		auth(env, {
			session: { expiresIn: 3600, updateAge: 600, freshAge: 300, additionalFields: { device: { type: "string", required: false }, risk: { type: "number", required: false, input: false, defaultValue: 0 } } },
			user: { deleteUser: { enabled: true } },
		}),
	"deferred-refresh": (env) => auth(env, { session: { expiresIn: 3600, updateAge: 600, deferSessionRefresh: true } }),

	"additional-fields": (env) =>
		auth(env, {
			user: {
				modelName: "users",
				fields: { email: "email_address", name: "full_name" },
				additionalFields: {
					nickname: { type: "string", required: false },
					age: { type: "number", required: false },
					newsletter: { type: "boolean", defaultValue: true },
					birthday: { type: "date", required: false },
					tags: { type: "string[]", required: false },
					role: { type: "string", input: false, defaultValue: "member" },
					plan: { type: ["free", "pro"], required: true },
					apiSecret: { type: "string", required: false, returned: false },
					settings: { type: "json", required: false },
				},
			},
			session: { modelName: "user_sessions", fields: { userId: "user_id", expiresAt: "expires_at" }, additionalFields: { deviceName: { type: "string", required: false, fieldName: "device_name" } } },
			account: { modelName: "user_accounts" },
			verification: { modelName: "verifications" },
		}),

	"rate-limit": (env) =>
		auth(env, {
			rateLimit: { enabled: true, window: 10, max: 5, customRules: { "/ok": false, "/get-session": { window: 60, max: 2 }, "/list-*": { window: 30, max: 1 } } },
			advanced: { ipAddress: { ipAddressHeaders: ["x-client-ip", "x-forwarded-for"], trustedProxies: ["192.0.2.0/24"] } },
		}),
	"rate-limit-database": (env) => auth(env, { rateLimit: { enabled: true, window: 10, max: 5, storage: "database" } }),

	secure: (env) =>
		auth(env, {
			...everythingAboutEmail(env),
			secret: undefined,
			secrets: [
				{ version: 2, value: "second-secret-0123456789-abcdefghijklmnopqrstuvwxyz" },
				{ version: 1, value: env.secret },
			],
			session: { cookieCache: { enabled: true, strategy: "jwe" } },
			account: { encryptOAuthTokens: true },
			socialProviders: { google: { clientId: "google-id", clientSecret: "google-secret" } },
			advanced: {
				cookiePrefix: "custom",
				crossSubDomainCookies: { enabled: true, domain: "example.com" },
				defaultCookieAttributes: { sameSite: "none", partitioned: true },
				cookies: { session_token: { name: "sid", attributes: { sameSite: "strict" } } },
			},
		}),


	paths: (env) => auth(env, { basePath: "/custom/auth", advanced: { skipTrailingSlashes: true }, onAPIError: { errorURL: "https://app.example.com/auth-error" }, disabledPaths: ["/sign-out"] }),
	"dynamic-base-url": (env) =>
		auth(env, {
			...everythingAboutEmail(env),
			baseURL: { allowedHosts: ["localhost:3000", "*.tenants.example.com"], fallback: "http://localhost:3000" },
			advanced: { trustedProxyHeaders: true },
		}),
	"open-csrf": (env) => auth(env, { advanced: { disableCSRFCheck: true, disableOriginCheck: ["/sign-in/social"] as any }, socialProviders: { google: { clientId: "google-id", clientSecret: "google-secret" } } }),

	social: (env) =>
		auth(env, {
			socialProviders: { google: { clientId: "google-id", clientSecret: "google-secret" }, github: { clientId: "github-id", clientSecret: "github-secret" }, discord: { clientId: "discord-id", clientSecret: "discord-secret", overrideUserInfoOnSignIn: true } },
			account: { accountLinking: { enabled: true, trustedProviders: ["google"] } },
			user: { deleteUser: { enabled: true } },
		}),
	"social-linking": (env) =>
		auth(env, {
			socialProviders: { google: { clientId: "google-id", clientSecret: "google-secret" }, github: { clientId: "github-id", clientSecret: "github-secret" } },
			account: { encryptOAuthTokens: true, updateAccountOnSignIn: false, accountLinking: { enabled: true, trustedProviders: ["github"], allowDifferentEmails: true, allowUnlinkingAll: true, updateUserInfoOnLink: true } },
		}),
	"social-cookie-state": (env) =>
		auth(env, { socialProviders: { google: { clientId: "google-id", clientSecret: "google-secret" } }, account: { storeStateStrategy: "cookie", storeAccountCookie: true } }),
	"social-providers": (env) => auth(env, { socialProviders }),
	"social-nonce": (env) =>
		auth(env, {
			socialProviders: {
				google: { clientId: "google-id", clientSecret: "google-secret", requireIssuedIdTokenNonce: true },
				apple: { clientId: "apple-id", clientSecret: "apple-secret", requireIssuedIdTokenNonce: true },
				facebook: { clientId: "facebook-id", clientSecret: "facebook-secret" },
			},
		}),

	"secondary-storage": (env) =>
		auth(env, {
			...everythingAboutEmail(env),
			secondaryStorage: secondaryStorage(env),
			session: { storeSessionInDatabase: false },
			rateLimit: { enabled: true, window: 10, max: 20, storage: "secondary-storage" },
		}),
	stateless: (env) => auth(env, { emailAndPassword: undefined, socialProviders: { google: { clientId: "google-id", clientSecret: "google-secret" } } }),

	"uuid-ids": (env) => auth(env, { ...everythingAboutEmail(env), advanced: { database: { generateId: "uuid" } } }),
	"serial-ids": (env) => auth(env, { ...everythingAboutEmail(env), advanced: { database: { generateId: "serial" } } }),
	"hashed-identifiers": (env) => auth(env, { ...everythingAboutEmail(env), verification: { storeIdentifier: "hashed" } }),

	hooks: (env) =>
		auth(env, {
			...everythingAboutEmail(env),
			hooks: {
				before: createAuthMiddleware(async (ctx) => {
					env.send("before", { path: ctx.path });
					if (ctx.path === "/sign-up/email" && ctx.body?.email?.endsWith("@blocked.example.com")) throw new APIError("BAD_REQUEST", { message: "This domain is blocked", code: "DOMAIN_BLOCKED" });
					if (ctx.path === "/sign-up/email" && ctx.body?.name === "rewrite") return { context: { ...ctx, body: { ...ctx.body, name: "Rewritten" } } };
				}),
				after: createAuthMiddleware(async (ctx) => {
					env.send("after", { path: ctx.path, newSession: !!ctx.context.newSession });
					if (ctx.path === "/ok") ctx.setHeader("x-after-hook", "yes");
				}),
			},
			databaseHooks: {
				user: {
					create: {
						before: async (user) => {
							env.send("user.create.before", { email: user.email });
							if (user.name === "veto") return false;
							if (user.name === "reject") throw new APIError("FORBIDDEN", { message: "Rejected by hook", code: "REJECTED" });
							return { data: { ...user, image: "https://app.example.com/default.png" } };
						},
						after: async (user) => env.send("user.create.after", { email: user.email }),
					},
					update: { before: async (user) => (user.name === "veto" ? false : { data: { ...user, ...(user.name ? { name: `${user.name}!` } : {}) } }), after: async (user) => env.send("user.update.after", { name: user.name }) },
					delete: { before: async (user) => (user.name === "undeletable" ? false : undefined), after: async (user) => env.send("user.delete.after", { email: user.email }) },
				},
				session: {
					create: { before: async (session) => ({ data: { ...session, userAgent: "set by hook" } }), after: async () => env.send("session.create.after", {}) },
					delete: { after: async () => env.send("session.delete.after", {}) },
				},
				account: { create: { after: async (account) => env.send("account.create.after", { providerId: account.providerId }) } },
			},
		}),
};
