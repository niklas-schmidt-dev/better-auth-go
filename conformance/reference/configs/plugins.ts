import { apiKey } from "@better-auth/api-key";
import { electron } from "@better-auth/electron";
import { expo } from "@better-auth/expo";
import { i18n } from "@better-auth/i18n";
import { passkey } from "@better-auth/passkey";
import { APIError } from "better-auth/api";
import * as p from "better-auth/plugins";
import { createAccessControl } from "better-auth/plugins/access";
import { adminAc, defaultStatements, memberAc, ownerAc } from "better-auth/plugins/organization/access";
import { auth, type Configure, type Environment, sendResetPassword, sendVerificationEmail, withPlugins } from "./base.ts";
import { enterprise } from "./enterprise.ts";

const google = { google: { clientId: "google-id", clientSecret: "google-secret" } };

const sendInvitation = (env: Environment) => async (data: any) =>
	env.send("invitation", { id: data.id, to: data.email, role: data.role, organization: data.organization.slug, inviter: data.inviter.user.email });

/** Roles with a permission that is not built in. */
const statements = { ...defaultStatements, project: ["create", "share", "delete"] } as const;
const ac = createAccessControl(statements);
const roles = {
	owner: ac.newRole({ ...ownerAc.statements, project: ["create", "share", "delete"] }),
	admin: ac.newRole({ ...adminAc.statements, project: ["create", "share"] }),
	member: ac.newRole({ ...memberAc.statements, project: ["create"] }),
};

const record =
	(env: Environment, type: string) =>
	async (data: any): Promise<void> =>
		env.send(type, { organization: data.organization?.slug, user: data.user?.email, member: data.member?.role, team: data.team?.name, email: data.invitation?.email, role: data.newRole });

const captcha =
	(options: any): Configure =>
	(env) =>
		auth(env, { plugins: [p.captcha(options)], emailAndPassword: { enabled: true, sendResetPassword: sendResetPassword(env) } });

export const plugins: Record<string, Configure> = {
	username: withPlugins(() => [p.username()]),
	"username-rules": withPlugins(
		(env) => [
			p.username({ minUsernameLength: 5, maxUsernameLength: 10, usernameNormalization: false, usernameValidator: (name: string) => /^[a-zA-Z0-9-]+$/.test(name), displayUsername: false, immutableUsername: true } as any),
		],
		(env) => ({ emailAndPassword: { enabled: true, requireEmailVerification: true }, emailVerification: { sendVerificationEmail: sendVerificationEmail(env) } }),
	),

	"two-factor": withPlugins((env) => [
		p.twoFactor({
			issuer: "Conformance App",
			otpOptions: { sendOTP: async ({ user, otp }) => env.send("two-factor-otp", { to: user.email, otp }) },
			accountLockout: { maxFailedAttempts: 6 },
		}),
		p.username(),
	]),
	"two-factor-variants": withPlugins(
		(env) => [
			p.twoFactor({
				skipVerificationOnEnable: true,
				allowPasswordless: true,
				totpOptions: { digits: 8, period: 60 },
				otpOptions: { sendOTP: async ({ user, otp }) => env.send("two-factor-otp", { to: user.email, otp }), digits: 8, period: 1, storeOTP: "hashed", allowedAttempts: 2 },
				backupCodeOptions: { amount: 3, length: 12, storeBackupCodes: "plain" },
				trustDeviceMaxAge: 3600,
				twoFactorCookieMaxAge: 120,
			}),
		],
		() => ({ session: { cookieCache: { enabled: true, maxAge: 60 } } }),
	),

	"magic-link": withPlugins((env) => [p.magicLink({ sendMagicLink: async ({ email, url, token, metadata }: any) => env.send("magic-link", { to: email, url, token, metadata }) })]),
	"magic-link-strict": withPlugins((env) => [
		p.magicLink({ sendMagicLink: async ({ email, url, token }) => env.send("magic-link", { to: email, url, token }), disableSignUp: true, expiresIn: 60, allowedAttempts: 2, storeToken: "hashed" }),
	]),

	"email-otp": withPlugins(
		(env) => [p.emailOTP({ sendVerificationOTP: async ({ email, otp, type }) => env.send("otp", { to: email, otp, purpose: type }), changeEmail: { enabled: true } })],
		() => ({ user: { changeEmail: { enabled: true } } }),
	),
	"email-otp-strict": withPlugins(
		(env) => [
			p.emailOTP({
				sendVerificationOTP: async ({ email, otp, type }) => env.send("otp", { to: email, otp, purpose: type }),
				otpLength: 8,
				expiresIn: 60,
				allowedAttempts: 2,
				storeOTP: "hashed",
				disableSignUp: true,
				sendVerificationOnSignUp: true,
				overrideDefaultEmailVerification: true,
				resendStrategy: "rotate",
				changeEmail: { enabled: true, verifyCurrentEmail: true },
			}),
		],
		() => ({ emailAndPassword: { enabled: true, requireEmailVerification: true }, emailVerification: { autoSignInAfterVerification: true } }),
	),
	"email-otp-encrypted": withPlugins((env) => [p.emailOTP({ sendVerificationOTP: async ({ email, otp, type }) => env.send("otp", { to: email, otp, purpose: type }), storeOTP: "encrypted", resendStrategy: "reuse" })]),

	"phone-number": withPlugins((env) => [
		p.phoneNumber({
			sendOTP: async ({ phoneNumber, code }) => env.send("phone-otp", { to: phoneNumber, otp: code }),
			sendPasswordResetOTP: async ({ phoneNumber, code }) => env.send("phone-reset-otp", { to: phoneNumber, otp: code }),
			signUpOnVerification: { getTempEmail: (number) => `${number.replace("+", "")}@phone.example.com`, getTempName: (number) => number },
			callbackOnVerification: async ({ phoneNumber }) => env.send("phone-verified", { phoneNumber }),
			phoneNumberValidator: (number) => /^\+\d{8,15}$/.test(number),
		}),
	]),
	"phone-number-strict": withPlugins((env) => [p.phoneNumber({ sendOTP: async ({ phoneNumber, code }) => env.send("phone-otp", { to: phoneNumber, otp: code }), requireVerification: true, otpLength: 4, expiresIn: 60, allowedAttempts: 2 })]),

	anonymous: withPlugins(
		(env) => [p.anonymous({ onLinkAccount: async ({ anonymousUser, newUser }) => env.send("link-account", { from: anonymousUser.user.name, to: newUser.user.email }) }), p.magicLink({ sendMagicLink: async ({ email, url, token }) => env.send("magic-link", { to: email, url, token }) })],
		() => ({ socialProviders: google }),
	),
	"anonymous-kept": withPlugins(() => [p.anonymous({ emailDomainName: "guests.example.com", generateName: () => "Guest", disableDeleteAnonymousUser: true })]),

	admin: withPlugins(() => [p.admin({ defaultBanReason: "Spam", bannedUserMessage: "You are banned. Contact support." })], () => ({ socialProviders: google })),
	"admin-roles": withPlugins(() => {
		const access = createAccessControl({ user: ["create", "list", "get", "set-role", "ban", "impersonate", "impersonate-admins", "delete", "set-password", "update", "set-email"], session: ["list", "revoke", "delete"], report: ["read"] } as const);
		return [
			p.admin({
				ac: access,
				roles: {
					admin: access.newRole({ user: ["create", "list", "get", "set-role", "ban", "impersonate", "delete", "set-password", "update"], session: ["list", "revoke", "delete"], report: ["read"] }),
					support: access.newRole({ user: ["list", "get"], session: ["list"] }),
					user: access.newRole({ user: [], session: [] }),
				},
				adminRoles: ["admin"],
				defaultRole: "user",
				impersonationSessionDuration: 600,
				defaultBanExpiresIn: 3600,
			} as any),
		];
	}),

	organization: withPlugins((env) => [p.organization({ sendInvitationEmail: sendInvitation(env) })]),
	"organization-full": withPlugins((env) => [
		p.organization({
			ac,
			roles,
			teams: { enabled: true, maximumTeams: 3, maximumMembersPerTeam: 2 },
			dynamicAccessControl: { enabled: true, maximumRolesPerOrganization: 2 },
			sendInvitationEmail: sendInvitation(env),
			organizationHooks: {
				beforeCreateOrganization: async ({ organization }: any) => {
					if (organization.slug === "forbidden") throw new APIError("BAD_REQUEST", { message: "This slug is reserved", code: "RESERVED" });
					return { data: { ...organization, metadata: { ...organization.metadata, hooked: true } } };
				},
				afterCreateOrganization: record(env, "organization-created"),
				afterUpdateOrganization: record(env, "organization-updated"),
				afterDeleteOrganization: record(env, "organization-deleted"),
				afterAddMember: record(env, "member-added"),
				afterRemoveMember: record(env, "member-removed"),
				afterUpdateMemberRole: record(env, "role-updated"),
				afterCreateInvitation: record(env, "invitation-created"),
				afterAcceptInvitation: record(env, "invitation-accepted"),
				afterRejectInvitation: record(env, "invitation-rejected"),
				afterCancelInvitation: record(env, "invitation-cancelled"),
				afterCreateTeam: record(env, "team-created"),
				afterDeleteTeam: record(env, "team-deleted"),
			},
		} as any),
	]),
	"organization-limits": withPlugins((env) => [
		p.organization({
			sendInvitationEmail: sendInvitation(env),
			allowUserToCreateOrganization: async (user) => user.name !== "Mallory",
			organizationLimit: 2,
			membershipLimit: 2,
			invitationLimit: 2,
			invitationExpiresIn: 3600,
			creatorRole: "admin",
			cancelPendingInvitationsOnReInvite: true,
			requireEmailVerificationOnInvitation: true,
			disableOrganizationDeletion: true,
			schema: { organization: { modelName: "company", additionalFields: { region: { type: "string", required: true } } }, member: { additionalFields: { title: { type: "string", required: false } } } },
		}),
	]),

	"organization-columns": withPlugins(
		(env) => {
			// Creating an organization cannot supply columns of the first member.
			const extra = (name: string) => ({
				[`${name}Code`]: { type: "string", required: name !== "member" },
				[`${name}Seats`]: { type: "number", required: false },
				[`${name}Origin`]: { type: "string", required: true, input: false, defaultValue: "server" },
			});
			return [
				p.organization({
					ac,
					roles,
					teams: { enabled: true, defaultTeam: { enabled: false }, allowRemovingAllTeams: true },
					dynamicAccessControl: { enabled: true },
					sendInvitationEmail: sendInvitation(env),
					schema: {
						session: { fields: { activeOrganizationId: "active_org", activeTeamId: "active_team" } },
						organization: { modelName: "company", fields: { name: "title" }, additionalFields: extra("org") },
						member: { modelName: "employee", fields: { userId: "user_id" }, additionalFields: extra("member") },
						invitation: { modelName: "invite", fields: { inviterId: "inviter_id" }, additionalFields: extra("invite") },
						team: { modelName: "squad", additionalFields: extra("team") },
						teamMember: { modelName: "squad_member", fields: { membershipKey: "membership_key" } },
						organizationRole: { modelName: "company_role", fields: { permission: "grants" }, additionalFields: extra("role") },
					},
				} as any),
			];
		},
		() => ({ advanced: { database: { generateId: "uuid" } } }),
	),

	"api-key": withPlugins(() => [apiKey({ enableMetadata: true, enableSessionForAPIKeys: true, rateLimit: { enabled: false } })]),
	"api-key-rules": withPlugins(() => [
		apiKey([
			{
				configId: "default",
				defaultPrefix: "app_",
				defaultKeyLength: 40,
				requireName: true,
				minimumNameLength: 3,
				maximumNameLength: 12,
				minimumPrefixLength: 2,
				maximumPrefixLength: 6,
				apiKeyHeaders: ["x-api-key", "x-app-key"],
				keyExpiration: { defaultExpiresIn: 86_400, minExpiresIn: 1, maxExpiresIn: 30 },
				rateLimit: { enabled: true, timeWindow: 60_000, maxRequests: 2 },
				permissions: { defaultPermissions: { files: ["read"] } },
				startingCharactersConfig: { shouldStore: true, charactersLength: 8 },
			},
			{ configId: "team", references: "organization", disableKeyHashing: true, rateLimit: { enabled: false } },
		] as any),
		p.organization(),
	]),

	bearer: withPlugins(() => [p.bearer()]),
	"bearer-signed": withPlugins(() => [p.bearer({ requireSignature: true })]),

	jwt: withPlugins(() => [p.jwt()]),
	"jwt-options": withPlugins(() => [
		p.jwt({
			jwks: { keyPairConfig: { alg: "ES256" }, jwksPath: "/.well-known/jwks.json", rotationInterval: 3600, gracePeriod: 1800, disablePrivateKeyEncryption: true },
			jwt: { issuer: "https://issuer.example.com", audience: ["https://api.example.com", "other"], expirationTime: "1h", definePayload: ({ user }) => ({ email: user.email, scope: "read" }), getSubject: ({ session }) => `session:${session.id}` },
			disableSettingJwtHeader: true,
		}),
	]),

	"multi-session": withPlugins(() => [p.multiSession({ maximumSessions: 2 })]),

	"one-time-token": withPlugins(() => [p.oneTimeToken()]),
	"one-time-token-variants": withPlugins(() => [p.oneTimeToken({ disableClientRequest: true, expiresIn: 1, storeToken: "hashed", setOttHeaderOnNewSession: true })]),

	"device-authorization": withPlugins((env) => [
		p.deviceAuthorization({ expiresIn: "5m", interval: "2s", verificationUri: "/activate", validateClient: async (id) => id !== "blocked", onDeviceAuthRequest: async (clientId, scope) => env.send("device-request", { clientId, scope }) }),
		p.bearer(),
	]),

	"generic-oauth": withPlugins(
		() => [
			p.genericOAuth({
				config: [
					{ providerId: "discovered", discoveryUrl: "https://idp.example.com/.well-known/openid-configuration", clientId: "client", clientSecret: "secret", scopes: ["openid", "email", "profile"] },
					{ providerId: "manual", authorizationUrl: "https://idp.example.com/authorize", tokenUrl: "https://idp.example.com/token", userInfoUrl: "https://idp.example.com/userinfo", clientId: "client", clientSecret: "secret", authentication: "basic", pkce: true, scopes: ["email"], prompt: "consent", accessType: "offline", authorizationUrlParams: { resource: "x" }, tokenUrlParams: { extra: "1" } },
					{ providerId: "closed", authorizationUrl: "https://idp.example.com/authorize", tokenUrl: "https://idp.example.com/token", userInfoUrl: "https://idp.example.com/userinfo", clientId: "client", clientSecret: "secret", disableSignUp: true, responseMode: "form_post" },
					{ providerId: "mapped", authorizationUrl: "https://other-idp.example.com/authorize", tokenUrl: "https://other-idp.example.com/token", userInfoUrl: "https://other-idp.example.com/userinfo", clientId: "client", clientSecret: "secret", overrideUserInfo: true, mapProfileToUser: (profile) => ({ name: `Dr. ${profile.name}`, email: `mapped-${profile.email}` }) },
					{ providerId: "logout", discoveryUrl: "https://other-idp.example.com/.well-known/openid-configuration", endSessionEndpoint: "https://other-idp.example.com/logout", clientId: "client", clientSecret: "secret", scopes: ["openid"] },
				],
			}),
		],
		() => ({ account: { accountLinking: { enabled: true, trustedProviders: ["discovered"] } } }),
	),

	"oauth-proxy": withPlugins(() => [p.oAuthProxy({ productionURL: "https://auth.example.com" })], () => ({
		socialProviders: google,
		baseURL: { allowedHosts: ["localhost:3000", "auth.example.com"], fallback: "http://localhost:3000", protocol: "auto" },
		trustedOrigins: ["https://app.example.com", "http://localhost:3000", "https://auth.example.com"],
	})),
	"oauth-popup": withPlugins(() => [p.oauthPopup(), p.bearer()], () => ({ socialProviders: google })),
	"one-tap": withPlugins(() => [p.oneTap()], () => ({ socialProviders: google })),

	siwe: withPlugins((env) => [
		p.siwe({
			domain: "localhost:3000",
			getNonce: async () => "a1b2c3d4e5f6g7h8",
			verifyMessage: async (input) => {
				env.send("siwe-verify", input as any);
				return input.signature === "valid";
			},
			ensLookup: async ({ walletAddress }) => ({ name: `${walletAddress.slice(0, 6)}.eth`, avatar: "https://app.example.com/ens.png" }),
		}),
	]),

	passkey: withPlugins(() => [passkey({ rpID: "localhost", rpName: "Conformance", origin: "http://localhost:3000" })]),
	"passkey-first": withPlugins(() => [
		passkey({
			rpID: "localhost",
			rpName: "Conformance",
			origin: ["http://localhost:3000", "https://app.example.com"],
			authenticatorSelection: { residentKey: "required", userVerification: "required" },
			registration: { requireSession: false, resolveUser: async ({ context }: any) => ({ id: `new-${context}`, name: `${context}@example.com`, displayName: String(context) }) },
		} as any),
	]),

	"last-login-method": withPlugins((env) => [p.lastLoginMethod(), p.magicLink({ sendMagicLink: async ({ email, url, token }) => env.send("magic-link", { to: email, url, token }) })], () => ({ socialProviders: google })),
	"last-login-method-stored": withPlugins(() => [p.lastLoginMethod({ storeInDatabase: true, cookieName: "app.last_method", maxAge: 60 }), p.username()], () => ({ socialProviders: google })),

	"custom-session": withPlugins(
		() => [p.customSession(async ({ user, session }) => ({ user: { id: user.id, email: user.email, upper: user.name.toUpperCase() }, session: { id: session.id, token: session.token }, extra: { roles: ["a", "b"], nothing: null } }), undefined, { shouldMutateListDeviceSessionsEndpoint: true }), p.multiSession()],
		() => ({ session: { cookieCache: { enabled: true, maxAge: 60 } } }),
	),

	"open-api": withPlugins(() => [p.openAPI()]),
	"open-api-plugins": withPlugins(() => [p.openAPI({ path: "/docs", theme: "moon", nonce: "abc" }), p.username(), p.organization(), p.admin(), p.jwt()]),

	"captcha-turnstile": captcha({ provider: "cloudflare-turnstile", secretKey: "secret" }),
	"captcha-recaptcha": captcha({ provider: "google-recaptcha", secretKey: "secret", minScore: 0.5, endpoints: ["/sign-in/*"] }),
	"captcha-hcaptcha": captcha({ provider: "hcaptcha", secretKey: "secret", siteKey: "site" }),
	"captcha-captchafox": captcha({ provider: "captchafox", secretKey: "secret", siteKey: "site" }),

	"have-i-been-pwned": withPlugins(() => [p.haveIBeenPwned({ customPasswordCompromisedMessage: "Choose another password." })], (env) => ({ emailAndPassword: { enabled: true, sendResetPassword: sendResetPassword(env) } })),

	i18n: withPlugins(
		() => [
			i18n({
				translations: { en: { INVALID_EMAIL_OR_PASSWORD: "Wrong email or password" }, de: { INVALID_EMAIL_OR_PASSWORD: "E-Mail oder Passwort ist falsch", USERNAME_IS_ALREADY_TAKEN: "Der Name ist vergeben" }, fr: { INVALID_EMAIL_OR_PASSWORD: "Identifiants invalides" } },
				detection: ["cookie", "session", "header"],
				userLocaleField: "language",
			} as any),
			p.username(),
		],
		() => ({ user: { additionalFields: { language: { type: "string", required: false } } } }),
	),

	expo: withPlugins(() => [expo()], () => ({ socialProviders: google, trustedOrigins: ["myapp://"] })),
	electron: withPlugins(() => [electron({ clientID: "desktop" } as any)], () => ({ socialProviders: google })),

	...enterprise,
};
