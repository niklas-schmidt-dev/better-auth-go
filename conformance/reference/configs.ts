import { core } from "./configs/core.ts";
import { plugins } from "./configs/plugins.ts";
import type { Configure } from "./configs/base.ts";

export type { Environment } from "./configs/base.ts";

/** The named configurations. README.md describes them for other servers. */
export const configs: Record<string, Configure> = { ...core, ...plugins };
