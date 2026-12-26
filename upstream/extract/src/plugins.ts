// Every server-side plugin with the option sets that change its surface: extra
// endpoints, tables, columns or validation. "default" is the plugin with
// nothing but its mandatory options.
import { apiKey } from "@better-auth/api-key";
import { cimd } from "@better-auth/cimd";
import { electron } from "@better-auth/electron";
import { expo } from "@better-auth/expo";
import { i18n } from "@better-auth/i18n";
import { mcp } from "@better-auth/mcp";
import { oauthDeviceAuthorization, oauthProvider } from "@better-auth/oauth-provider";
import { passkey } from "@better-auth/passkey";
import { scim } from "@better-auth/scim";
import { sso } from "@better-auth/sso";
import { stripe } from "@better-auth/stripe";
import * as p from "better-auth/plugins";

type Make = () => any;
export type PluginSpec = {
	package: string;
	configurations: Record<string, Make>;
	/** Plugins it cannot start without. */
	requires?: () => any[];
};

const send = async () => {};
const pages = { loginPage: "/login", consentPage: "/consent" };
const plans = [{ name: "pro", priceId: "price_pro" }];
const stripeClient = {} as any;
const extra = { reference: { type: "string", required: false }, secretNote: { type: "string", required: true, input: false, returned: false } } as const;
const orgStatements = {
	organization: ["update", "delete"],
	member: ["create", "update", "delete"],
	invitation: ["create", "cancel"],
	team: ["create", "update", "delete"],
	ac: ["create", "read", "update", "delete"],
} as const;
const lib = "better-auth";

export const plugins: Record<string, PluginSpec> = {
	admin: { package: lib, configurations: { default: () => p.admin() } },
	anonymous: { package: lib, configurations: { default: () => p.anonymous() } },
	"api-key": {
		package: "@better-auth/api-key",
		configurations: {
			default: () => apiKey(),
			"multiple-configurations": () => apiKey([{ configId: "user-keys" }, { configId: "org-keys", references: "organization" }] as any),
		},
	},
	bearer: { package: lib, configurations: { default: () => p.bearer() } },
	captcha: { package: lib, configurations: { default: () => p.captcha({ provider: "cloudflare-turnstile", secretKey: "secret" }) } },
	cimd: {
		package: "@better-auth/cimd",
		requires: () => [p.jwt(), oauthProvider(pages)],
		configurations: { default: () => cimd({ fetchClientMetadataResource: (async () => new Response()) as any }) },
	},
	"custom-session": {
		package: lib,
		configurations: { default: () => p.customSession(async (session) => session) },
	},
	"device-authorization": {
		package: lib,
		configurations: {
			default: () => p.deviceAuthorization(),
			"oauth-provider": () => oauthDeviceAuthorization({} as any),
		},
		requires: () => [p.jwt(), oauthProvider(pages)],
	},
	electron: { package: "@better-auth/electron", configurations: { default: () => electron() } },
	"email-otp": {
		package: lib,
		configurations: {
			default: () => p.emailOTP({ sendVerificationOTP: send }),
			"change-email": () => p.emailOTP({ sendVerificationOTP: send, changeEmail: { enabled: true, verifyCurrentEmail: true } }),
		},
	},
	expo: { package: "@better-auth/expo", configurations: { default: () => expo() } },
	"generic-oauth": {
		package: lib,
		configurations: {
			default: () => p.genericOAuth({ config: [{ providerId: "custom", clientId: "id", clientSecret: "secret", authorizationUrl: "https://idp.example.com/authorize", tokenUrl: "https://idp.example.com/token" }] }),
		},
	},
	"have-i-been-pwned": { package: lib, configurations: { default: () => p.haveIBeenPwned() } },
	i18n: { package: "@better-auth/i18n", configurations: { default: () => i18n({ translations: { en: {} } } as any) } },
	jwt: {
		package: lib,
		configurations: {
			default: () => p.jwt(),
			"custom-jwks-path": () => p.jwt({ jwks: { jwksPath: "/.well-known/jwks.json" } }),
		},
	},
	"last-login-method": {
		package: lib,
		configurations: { default: () => p.lastLoginMethod(), "store-in-database": () => p.lastLoginMethod({ storeInDatabase: true }) },
	},
	"magic-link": { package: lib, configurations: { default: () => p.magicLink({ sendMagicLink: send }) } },
	mcp: {
		package: "@better-auth/mcp",
		requires: () => [p.jwt()],
		configurations: { default: () => mcp({ ...pages, resource: "https://api.example.com/mcp" }) },
	},
	"multi-session": { package: lib, configurations: { default: () => p.multiSession() } },
	"oauth-popup": { package: lib, configurations: { default: () => p.oauthPopup() } },
	"oauth-provider": {
		package: "@better-auth/oauth-provider",
		requires: () => [p.jwt()],
		configurations: { default: () => oauthProvider(pages) },
	},
	"oauth-proxy": { package: lib, configurations: { default: () => p.oAuthProxy() } },
	"one-tap": { package: lib, configurations: { default: () => p.oneTap({ clientId: "id" }) } },
	"one-time-token": { package: lib, configurations: { default: () => p.oneTimeToken() } },
	"open-api": { package: lib, configurations: { default: () => p.openAPI() } },
	organization: {
		package: lib,
		configurations: {
			default: () => p.organization(),
			teams: () => p.organization({ teams: { enabled: true } }),
			"dynamic-access-control": () => p.organization({ ac: p.createAccessControl({ ...orgStatements }), dynamicAccessControl: { enabled: true } }),
			"additional-fields": () =>
				p.organization({
					teams: { enabled: true },
					schema: {
						organization: { additionalFields: extra },
						member: { additionalFields: extra },
						invitation: { additionalFields: extra },
						team: { additionalFields: extra },
					},
				} as any),
		},
	},
	passkey: { package: "@better-auth/passkey", configurations: { default: () => passkey() } },
	"phone-number": {
		package: lib,
		configurations: { default: () => p.phoneNumber({ sendOTP: send }) },
	},
	scim: {
		package: "@better-auth/scim",
		configurations: {
			default: () => scim({ connections: [{ id: "directory", credentials: [{ type: "bearer", id: "primary", token: "0123456789abcdef0123456789abcdef" }] }] } as any),
			"managed-connections": () => scim({ connections: [], managedConnections: { credentialHashSecret: "0123456789abcdef0123456789abcdef" } } as any),
		},
	},
	siwe: {
		package: lib,
		configurations: { default: () => p.siwe({ domain: "example.com", getNonce: async () => "nonce", verifyMessage: async () => true }) },
	},
	sso: {
		package: "@better-auth/sso",
		configurations: {
			default: () => sso(),
			"domain-verification": () => sso({ domainVerification: { enabled: true } }),
			"shared-redirect": () => sso({ redirectURI: "/sso/callback" }),
			"single-logout": () => sso({ saml: { enableSingleLogout: true } }),
		},
	},
	stripe: {
		package: "@better-auth/stripe",
		configurations: {
			default: () => stripe({ stripeClient, stripeWebhookSecret: "whsec" }),
			subscriptions: () => stripe({ stripeClient, stripeWebhookSecret: "whsec", subscription: { enabled: true, plans } }),
			"organization-customers": () => stripe({ stripeClient, stripeWebhookSecret: "whsec", subscription: { enabled: true, plans }, organization: { enabled: true } }),
		},
		requires: () => [p.organization()],
	},
	"two-factor": {
		package: lib,
		configurations: { default: () => p.twoFactor(), otp: () => p.twoFactor({ otpOptions: { sendOTP: send } }) },
	},
	username: {
		package: lib,
		configurations: { default: () => p.username(), "without-display-username": () => p.username({ displayUsername: false }) },
	},
};

// Packages that not every tracked version publishes.
const optional = async (name: string): Promise<any> => import(name).catch(() => undefined);
const cibaPackage = await optional("@better-auth/ciba");
if (cibaPackage) {
	plugins.ciba = {
		package: "@better-auth/ciba",
		requires: () => [p.jwt(), oauthProvider(pages)],
		configurations: { default: () => cibaPackage.ciba({ sendNotification: send, sendApprovalNotification: send, notifyUser: send }) },
	};
}
