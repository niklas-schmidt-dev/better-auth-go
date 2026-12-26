// Writes manifest.json for the installed Better Auth version.
// Usage: node src/extract.ts <output directory>; run.sh does it for the
// tracked versions.
//
// core                 endpoints by auth.api key, error codes, tables with
//                      columns, cookies, and the rate limit of every path
//                      that does not have the default one
// plugins.<name>       errorCodes, cookies, and per configuration what the
//                      plugin adds to the core (or to the plugins it needs).
//                      "default" is complete, the others list what differs
//                      from it. "extends" marks tables of somebody else
// combined             all plugins at once: "METHOD path plugin" by key, and
//                      the limits that apply then
// socialProviders      authorization URL and capabilities of each provider
//
// Inputs are JSON Schema. Members that start with x- mark behavior that JSON
// Schema cannot express: refinements, coercion, opaque types. Columns:
// "required" is NOT NULL, "requiredImplicit" means that a missing value is not
// an input error, "hidden" columns are never returned, "input": false ones
// cannot be set by clients.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { BASE_ERROR_CODES } from "@better-auth/core/error";
import { getAuthTables } from "@better-auth/core/db";
import { canonical, describeEndpoint, describeErrors, describeTables, type Json } from "./describe.ts";
import { plugins } from "./plugins.ts";
import { pluginCookies } from "./cookies.ts";
import { describeProviders } from "./social.ts";

const base = { baseURL: "http://localhost:3000", secret: "extract-extract-extract-extract-0123456789", logger: { disabled: true }, telemetry: { enabled: false } } as const;

// The memory adapter expects an array for every table. Create them on demand.
const store = () => new Proxy({} as Record<string, any[]>, { get: (rows, table: string) => (rows[table] ??= []) });

function options(extra: Record<string, unknown> = {}) {
	return { ...base, database: memoryAdapter(store()), emailAndPassword: { enabled: true }, ...extra } as any;
}

function endpointsOf(auth: any): Record<string, any> {
	return Object.fromEntries(Object.entries<any>(auth.api).filter(([, e]) => e && (e.options || e.path)));
}

const describeEndpoints = (endpoints: Record<string, any>) =>
	canonical(Object.fromEntries(Object.entries(endpoints).map(([key, e]) => [key, describeEndpoint(e)])));

/** Asks the real rate limiter which rule applies to each path. The custom rule
 * sees the resolved limit and aborts before anything runs. */
async function rateLimits(pluginList: any[], paths: string[]): Promise<Record<string, Json>> {
	const abort = new Error("probe");
	let seen: { window: number; max: number } | undefined;
	const auth = betterAuth(
		options({
			plugins: pluginList,
			rateLimit: {
				enabled: true,
				storage: "memory",
				customRules: {
					"/**": (_: Request, current: { window: number; max: number }) => {
						seen = { ...current };
						throw abort;
					},
				},
			},
		}),
	);
	const out: Record<string, Json> = {};
	for (const path of [...new Set(paths)].sort()) {
		seen = undefined;
		const url = `${base.baseURL}/api/auth${path.replace(/[:*]+\w*/g, "x")}`;
		await auth.handler(new Request(url, { headers: { "x-forwarded-for": "192.0.2.1" } })).catch((e) => {
			if (e !== abort) throw e;
		});
		if (!seen) throw new Error(`no rate limit decision for ${path}`);
		const rule = seen as { window: number; max: number };
		if (rule.window !== 10 || rule.max !== 100) out[path] = rule;
	}
	return out;
}

const pathsOf = (endpoints: Record<string, any>) =>
	Object.values(endpoints).filter((e) => e.path && !e.options?.metadata?.SERVER_ONLY).map((e) => e.path as string);

/** Keeps the entries of `after` that `before` lacks or that changed. */
function additions(before: any, after: any): any {
	return Object.fromEntries(Object.entries(after).filter(([key, value]) => JSON.stringify(before[key]) !== JSON.stringify(value)));
}

/** Table differences on column level, so that a plugin that adds one column to
 * user does not repeat the user table. */
function tableAdditions(before: any, after: any): any {
	const out: any = {};
	for (const [key, table] of Object.entries<any>(after)) {
		if (!before[key]) {
			out[key] = table;
			continue;
		}
		const columns = additions(before[key].columns, table.columns);
		const indexes = (table.indexes ?? []).filter((i: any) => !(before[key].indexes ?? []).some((b: any) => JSON.stringify(b) === JSON.stringify(i)));
		if (Object.keys(columns).length || indexes.length) out[key] = canonical({ extends: true, columns, indexes: indexes.length ? indexes : undefined });
	}
	return out;
}

const cookieTable = async (extra: Record<string, unknown>) => {
	const ctx: any = await betterAuth(options(extra)).$context;
	return canonical(Object.fromEntries(Object.values<any>(ctx.authCookies).map((c) => [c.name, c.attributes])));
};

async function main() {
	const require = createRequire(import.meta.url);
	const version = JSON.parse(readFileSync(findPackageJSON(require.resolve("better-auth")), "utf8")).version as string;
	const betterCall = JSON.parse(readFileSync(findPackageJSON(require.resolve("better-call")), "utf8")).version as string;

	const coreAuth = betterAuth(options());
	const coreEndpoints = endpointsOf(coreAuth);
	const coreDescribed = describeEndpoints(coreEndpoints);
	const coreTables: any = describeTables(getAuthTables(options({ rateLimit: { storage: "database" } })));
	const coreLimits = await rateLimits([], pathsOf(coreEndpoints));

	const pluginManifest: Record<string, any> = {};
	for (const [id, spec] of Object.entries(plugins).sort(([a], [b]) => (a < b ? -1 : 1))) {
		const configurations: Record<string, any> = {};
		let errorCodes: Json = {};
		let effective = id;
		for (const [name, make] of Object.entries(spec.configurations)) {
			const required = spec.requires?.() ?? [];
			const instance = make();
			effective = instance.id;
			errorCodes = describeErrors(instance.$ERROR_CODES);
			const before = betterAuth(options({ plugins: required }));
			const beforeEndpoints = required.length ? describeEndpoints(endpointsOf(before)) : coreDescribed;
			const all = [...required, instance];
			const auth = betterAuth(options({ plugins: all }));
			const context: any = await auth.$context;
			const endpoints = endpointsOf(auth);
			const beforeLimits = required.length ? await rateLimits(required, [...pathsOf(coreEndpoints), ...pathsOf(endpoints)]) : { ...coreLimits };
			configurations[name] = canonical({
				endpoints: additions(beforeEndpoints, describeEndpoints(endpoints)),
				tables: tableAdditions(
					describeTables(getAuthTables(options({ rateLimit: { storage: "database" }, plugins: required }))),
					describeTables(getAuthTables({ ...context.options, rateLimit: { storage: "database" } })),
				),
				rateLimits: additions(beforeLimits, await rateLimits(all, [...pathsOf(coreEndpoints), ...pathsOf(endpoints)])),
				middlewares: instance.middlewares?.map((m: any) => m.path),
				hooks: { before: instance.hooks?.before?.length ?? 0, after: instance.hooks?.after?.length ?? 0 },
				interceptsRequests: instance.onRequest ? true : undefined,
				interceptsResponses: instance.onResponse ? true : undefined,
			});
		}
		// Later configurations list only what differs from the default one.
		const { default: first, ...rest } = configurations;
		for (const [name, config] of Object.entries(rest)) {
			rest[name] = canonical({
				...config,
				endpoints: additions(first.endpoints, config.endpoints),
				removedEndpoints: Object.keys(first.endpoints).filter((key) => !config.endpoints[key]),
				tables: tableAdditions(first.tables, config.tables),
				removedColumns: removedColumns(first.tables, config.tables),
				rateLimits: additions(first.rateLimits, config.rateLimits),
			});
			for (const key of ["removedEndpoints", "removedColumns"]) if (!rest[name][key].length) delete rest[name][key];
		}
		pluginManifest[id] = {
			package: spec.package,
			id: effective,
			errorCodes,
			cookies: pluginCookies(require, spec.package, id),
			configurations: { default: first, ...rest },
		};
	}

	// Everything at once: which plugin owns a route, and the limits that result
	// from the order of plugins. mcp is oauth-provider with other defaults.
	const together = Object.entries(plugins).filter(([id]) => id !== "mcp");
	const instances = together.map(([, spec]) => (spec.configurations.teams ?? spec.configurations["organization-customers"] ?? spec.configurations.default!)());
	const combined = endpointsOf(betterAuth(options({ plugins: instances })));
	const owner = (key: string) => instances.findLast((i) => i.endpoints?.[key])?.id ?? "core";

	const manifest = {
		version,
		betterCall,
		core: {
			endpoints: coreDescribed,
			errorCodes: describeErrors(BASE_ERROR_CODES as any),
			tables: coreTables,
			cookies: {
				http: await cookieTable({}),
				https: await cookieTable({ baseURL: "https://auth.example.com" }),
				crossSubDomain: await cookieTable({ baseURL: "https://auth.example.com", advanced: { crossSubDomainCookies: { enabled: true, domain: "example.com" } } }),
				other: pluginCookies(require, "better-auth", ""),
			},
			rateLimits: { default: { window: 10, max: 100 }, ...coreLimits },
		},
		plugins: pluginManifest,
		combined: {
			plugins: instances.map((i) => i.id),
			endpoints: canonical(
				Object.fromEntries(Object.entries(combined).map(([key, e]) => [key, `${[e.options?.method ?? "*"].flat().join("|")} ${e.options?.metadata?.SERVER_ONLY || !e.path ? "(server only)" : e.path} ${owner(key)}`])),
			),
			rateLimits: canonical(await rateLimits(instances, pathsOf(combined))),
		},
		socialProviders: await describeProviders(),
	};

	const out = resolve(process.argv[2] ?? join("..", version));
	mkdirSync(out, { recursive: true });
	const file = join(out, "manifest.json");
	writeFileSync(file, JSON.stringify(manifest, null, "\t") + "\n");
	const count = Object.values<any>(pluginManifest).reduce((n, p) => n + Object.keys(p.configurations.default.endpoints).length, Object.keys(coreDescribed).length);
	console.log(`${file}: ${count} endpoints, ${Object.keys(pluginManifest).length} plugins, ${Object.keys(manifest.socialProviders).length} social providers`);
}

function removedColumns(before: any, after: any): string[] {
	return Object.entries<any>(before).flatMap(([key, table]) => Object.keys(table.columns).filter((c) => !after[key]?.columns[c]).map((c) => `${key}.${c}`));
}

function findPackageJSON(entry: string): string {
	for (let dir = dirname(entry); ; dir = dirname(dir)) {
		const file = join(dir, "package.json");
		try {
			if (JSON.parse(readFileSync(file, "utf8")).version) return file;
		} catch {}
		if (dir === dirname(dir)) throw new Error(`no package.json above ${entry}`);
	}
}

await main();
