import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import type { Json } from "./describe.ts";

// Plugins create their cookies inside handlers, so there is no table to read
// at runtime. The published code is unminified: the calls that create cookies
// are read from it, with the text of the attribute overrides.
const call = /createAuthCookie\(\s*([^,()]+?)\s*(?:,\s*(\{[^}]*\})\s*)?\)/g;

function modules(dir: string): string[] {
	return readdirSync(dir, { recursive: true, encoding: "utf8" }).filter((f) => f.endsWith(".mjs")).map((f) => join(dir, f)).sort();
}

export function pluginCookies(require: NodeJS.Require, pkg: string, plugin: string): Json {
	const dist = dirname(require.resolve(pkg));
	const all = modules(dist);
	const texts = new Map(all.map((file) => [file, readFileSync(file, "utf8")]));
	const literal = (pattern: RegExp) => {
		for (const text of texts.values()) {
			const found = text.match(pattern);
			if (found) return found[1]!;
		}
		return undefined;
	};
	// A name is a literal, `override ?? "default"`, a constant, or an option
	// whose default is spelled `option: "default"`.
	const resolve = (expression: string): string =>
		expression.match(/"([^"]+)"$/)?.[1] ??
		literal(new RegExp(`(?:const|var|let) ${expression} = "([^"]+)"`)) ??
		literal(new RegExp(`\\b${expression.split(".").at(-1)}: "([^"]+)"`)) ??
		`<${expression}>`;
	const folder = plugin === "have-i-been-pwned" ? "haveibeenpwned" : plugin;
	const mine = all.filter((file) => {
		const relative = file.slice(dist.length);
		if (pkg !== "better-auth") return true;
		return plugin === "" ? !relative.startsWith("/plugins/") : relative.startsWith(`/plugins/${folder}/`);
	});
	const out: Record<string, string[]> = {};
	for (const file of mine) {
		for (const [, name, attributes] of texts.get(file)!.matchAll(call)) {
			const list = (out[resolve(name!)] ??= []);
			const text = (attributes ?? "{}").replace(/\s+/g, " ");
			if (!list.includes(text)) list.push(text);
		}
	}
	return Object.fromEntries(Object.entries(out).sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, v]) => [k, v.sort()]));
}
