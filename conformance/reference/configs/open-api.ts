import { apiKey } from "@better-auth/api-key";
import * as p from "better-auth/plugins";
import { type Configure, withPlugins } from "./base.ts";

const send = async () => {};

/** Documents of all plugins that the configurations in plugins.ts leave out. */
export const openAPI: Record<string, Configure> = {
	"open-api-more": withPlugins(
		() => [
			p.openAPI(),
			p.anonymous(),
			p.twoFactor(),
			p.magicLink({ sendMagicLink: send }),
			p.emailOTP({ sendVerificationOTP: send, changeEmail: { enabled: true } }),
			p.phoneNumber({ sendOTP: send }),
			p.multiSession(),
			p.oneTimeToken(),
			p.siwe({ domain: "example.com", getNonce: async () => "nonce", verifyMessage: async () => true }),
			p.oneTap({ clientId: "id" }),
			p.organization({ teams: { enabled: true }, ac: p.createAccessControl({ ac: ["read"] } as const), dynamicAccessControl: { enabled: true }, schema: { organization: { additionalFields: { region: { type: "string", required: true } } } } } as any),
			apiKey(),
		],
		() => ({
			user: {
				additionalFields: {
					nickname: { type: "string", required: true },
					note: { type: "string", required: false },
					tags: { type: "string[]", required: false },
					score: { type: "number", required: true, defaultValue: 1 },
					hidden: { type: "string", required: false, returned: false },
					readOnly: { type: "date", required: false, input: false },
				},
			},
			disabledPaths: ["/sign-in/email", "/ok"],
			rateLimit: { enabled: false, storage: "database" },
		}),
	),
};
