import { apiKeys } from "./configs/api-key.ts";
import { core } from "./configs/core.ts";
import { oauthAuthorize } from "./configs/oauth-authorize.ts";
import { oauthClient } from "./configs/oauth-client.ts";
import { oauthDelegation } from "./configs/oauth-delegation.ts";
import { oauthTokens } from "./configs/oauth-tokens.ts";
import { openAPI } from "./configs/open-api.ts";
import { plugins } from "./configs/plugins.ts";
import { protection } from "./configs/protection.ts";
import { signIn } from "./configs/sign-in.ts";
import { stripeConfigs } from "./configs/stripe.ts";
import { tokens } from "./configs/tokens.ts";
import type { Configure } from "./configs/base.ts";

export type { Environment } from "./configs/base.ts";

/** The named configurations. README.md describes them for other servers. */
export const configs: Record<string, Configure> = { ...core, ...plugins, ...apiKeys, ...oauthAuthorize, ...oauthClient, ...oauthDelegation, ...oauthTokens, ...openAPI, ...protection, ...signIn, ...stripeConfigs, ...tokens };
