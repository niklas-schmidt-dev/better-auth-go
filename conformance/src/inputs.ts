import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { type Context, password } from "./scenario.ts";

// Sends wrong values for every member of every input in the manifest, so that
// validation and its messages are compared without a scenario for each.

type Schema = { type?: string; enum?: unknown[]; const?: unknown; format?: string; properties?: Record<string, Schema>; required?: string[]; items?: Schema; anyOf?: Schema[]; oneOf?: Schema[]; allOf?: Schema[] };
export type Endpoint = { path: string | null; methods: string[]; serverOnly?: boolean; body?: Schema; query?: Schema };

const root = join(process.env.PROJECT_DIR ?? join(dirname(fileURLToPath(import.meta.url)), ".."), "../upstream");
const versions = JSON.parse(readFileSync(join(root, "versions.json"), "utf8"));
export const manifest = JSON.parse(readFileSync(join(root, process.env.BETTER_AUTH_VERSION ?? versions[versions.track].version, "manifest.json"), "utf8"));

/** All members of an object and of its alternatives. */
function members(schema: Schema | undefined): Record<string, Schema> {
	if (!schema) return {};
	return Object.assign({}, ...[...(schema.anyOf ?? []), ...(schema.oneOf ?? []), ...(schema.allOf ?? [])].map(members), schema.properties);
}

/** A value the schema accepts. */
function example(name: string, schema: Schema): unknown {
	const alternative = schema.anyOf?.[0] ?? schema.oneOf?.[0];
	if (alternative) return example(name, alternative);
	if (schema.const !== undefined) return schema.const;
	if (schema.enum) return schema.enum[0];
	if (/password/i.test(name)) return password;
	if (schema.format === "email" || name === "email") return "ada@example.com";
	if (/url|redirectTo/i.test(name)) return "/next";
	switch (schema.type) {
		case "string":
			return "value";
		case "boolean":
			return true;
		case "number":
		case "integer":
			return 1;
		case "array":
			return [example(name, schema.items ?? {})];
		case "object":
			return Object.fromEntries(Object.entries(schema.properties ?? {}).map(([key, member]) => [key, example(key, member)]));
	}
	return "value";
}

const wrong = [undefined, null, 5, "", " x ", true, [], {}, ["x"]];
const text = (value: unknown) => (value === undefined ? "absent" : JSON.stringify(value));

export async function inputs(t: Context, endpoints: Record<string, Endpoint>) {
	for (const [name, endpoint] of Object.entries(endpoints)) {
		if (endpoint.serverOnly || !endpoint.path) continue;
		const path = endpoint.path.replace(/:\w+/g, "value");
		const method = endpoint.methods.includes("POST") ? "POST" : endpoint.methods[0]!;
		const body = members(endpoint.body);
		const query = members(endpoint.query);
		const valid = Object.fromEntries(Object.entries(body).map(([key, schema]) => [key, example(key, schema)]));
		const parameters = Object.fromEntries(Object.entries(query).map(([key, schema]) => [key, String(example(key, schema))]));
		// The last request may end the session, so every endpoint has a user.
		const browser = t.browser();
		await t.signUp(browser, `${name.toLowerCase()}@example.com`);
		const send = (label: string, json: unknown, search: Record<string, string>) => browser.request(path, { method, json: method === "GET" ? undefined : json, query: Object.keys(search).length ? search : undefined, label: `${name} ${label}` });
		for (const key of Object.keys(query)) {
			const { [key]: _, ...rest } = parameters;
			for (const value of [undefined, "", "x"]) await send(`?${key} ${text(value)}`, valid, value === undefined ? rest : { ...rest, [key]: value });
		}
		if (method === "GET") {
			await send("without parameters", undefined, {});
			await send("valid", undefined, parameters);
			continue;
		}
		for (const whole of [[], "x", null, {}]) await send(`body ${text(whole)}`, whole, parameters);
		for (const key of Object.keys(body)) for (const value of wrong) await send(`${key} ${text(value)}`, { ...valid, [key]: value }, parameters);
		await send("valid", valid, parameters);
	}
}

/** Sends every method to every route, without a session. */
export async function methods(t: Context, endpoints: Record<string, Endpoint>) {
	const browser = t.browser();
	const paths = new Set(Object.values(endpoints).flatMap((e) => (e.path && !e.serverOnly ? [e.path.replace(/:\w+/g, "value")] : [])));
	for (const path of paths) {
		for (const method of ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]) await browser.request(path, { method, json: method === "POST" ? {} : undefined });
		await browser.request(`${path}/`);
	}
}
