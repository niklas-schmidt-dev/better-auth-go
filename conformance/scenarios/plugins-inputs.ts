import { type Endpoint, inputs, manifest, methods } from "../src/inputs.ts";
import { scenario } from "../src/scenario.ts";

/** Configurations and the plugin in the manifest whose endpoints they have. */
const plugins: Record<string, string> = {
	admin: "admin",
	anonymous: "anonymous",
	"api-key": "api-key",
	ciba: "ciba",
	"device-authorization": "device-authorization",
	"email-otp": "email-otp",
	"generic-oauth": "generic-oauth",
	jwt: "jwt",
	"magic-link": "magic-link",
	mcp: "mcp",
	"multi-session": "multi-session",
	"oauth-popup": "oauth-popup",
	"oauth-provider": "oauth-provider",
	"oauth-proxy": "oauth-proxy",
	"one-tap": "one-tap",
	"one-time-token": "one-time-token",
	"organization-full": "organization",
	passkey: "passkey",
	"phone-number": "phone-number",
	"scim-managed": "scim",
	siwe: "siwe",
	"sso-saml": "sso",
	"stripe-organization": "stripe",
	"two-factor": "two-factor",
	username: "username",
};

for (const [config, plugin] of Object.entries(plugins)) {
	const endpoints: Record<string, Endpoint> = Object.assign({}, ...Object.values<any>(manifest.plugins[plugin].configurations).map((c) => c.endpoints));
	scenario(config, "wrong values for every input", (t) => inputs(t, endpoints));
	scenario(config, "every method on every route", (t) => methods(t, endpoints));
}
