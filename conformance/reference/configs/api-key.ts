import { apiKey } from "@better-auth/api-key";
import * as p from "better-auth/plugins";
import { type Configure, withPlugins } from "./base.ts";
import { secondaryStorage } from "./core.ts";

const limits = { enableMetadata: true, enableSessionForAPIKeys: true, rateLimit: { enabled: true, timeWindow: 60_000, maxRequests: 3 } };

/** Where API keys can be stored. */
export const apiKeys: Record<string, Configure> = {
	"api-key-secondary": withPlugins((env) => [apiKey({ ...limits, storage: "secondary-storage", customStorage: secondaryStorage(env) })]),
	"api-key-fallback": withPlugins((env) => [apiKey({ ...limits, storage: "secondary-storage", fallbackToDatabase: true, customStorage: secondaryStorage(env) })]),
	"api-key-admin": withPlugins(() => [apiKey({ ...limits, keyExpiration: { disableCustomExpiresTime: true }, startingCharactersConfig: { shouldStore: false } }), p.admin(), p.organization()]),
};
