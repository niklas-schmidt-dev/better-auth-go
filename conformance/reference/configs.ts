import { apiKeys } from "./configs/api-key.ts";
import { core } from "./configs/core.ts";
import { openAPI } from "./configs/open-api.ts";
import { plugins } from "./configs/plugins.ts";
import { protection } from "./configs/protection.ts";
import { stripeConfigs } from "./configs/stripe.ts";
import { tokens } from "./configs/tokens.ts";
import type { Configure } from "./configs/base.ts";

export type { Environment } from "./configs/base.ts";

/** The named configurations. README.md describes them for other servers. */
export const configs: Record<string, Configure> = { ...core, ...plugins, ...apiKeys, ...openAPI, ...protection, ...stripeConfigs, ...tokens };
