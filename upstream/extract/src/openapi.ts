// Writes what upstream says about its endpoints by hand, in OpenAPI metadata:
// texts, responses, and request bodies and parameters that do not follow from
// the validation schema. plugins/openapi adds the rest from the Go types.
// Usage: node src/openapi.ts <output file>; run.sh does it for the version this
// branch follows.
import { writeFileSync } from "node:fs";
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { canonical } from "./describe.ts";
import { plugins } from "./plugins.ts";

const store = () => new Proxy({} as Record<string, any[]>, { get: (rows, table: string) => (rows[table] ??= []) });
const base = { baseURL: "http://localhost:3000", secret: "extract-extract-extract-extract-0123456789", logger: { disabled: true }, telemetry: { enabled: false } };
const endpoints = (list: any[]) => betterAuth({ ...base, database: memoryAdapter(store()), emailAndPassword: { enabled: true }, plugins: list } as any).api as Record<string, any>;

/** Moves a list of required members that stands next to a schema into it. OpenAPI
 * does not know it there. */
function repaired(responses: Record<string, any> | undefined) {
	for (const response of Object.values(responses ?? {}))
		for (const media of Object.values<any>(response?.content ?? {}))
			if (media.required && media.schema) {
				media.schema.required ??= media.required;
				delete media.required;
			}
	return responses;
}

const out: Record<string, any> = {};
function collect(all: Record<string, any>, plugin?: any) {
	for (const [name, endpoint] of Object.entries(all)) {
		const options = endpoint?.options;
		if (!endpoint?.path || !options || options.metadata?.SERVER_ONLY || out[name] || (plugin && !plugin.endpoints?.[name])) continue;
		const { operationId, description, parameters, requestBody, responses } = options.metadata?.openapi ?? {};
		out[name] = canonical({ plugin: plugin?.id, operationId, description, parameters, requestBody, responses: repaired(responses) });
	}
}
collect(endpoints([]));
for (const spec of Object.values(plugins))
	for (const make of Object.values(spec.configurations)) {
		const plugin = make();
		collect(endpoints([...(spec.requires?.() ?? []), plugin]), plugin);
	}
const lines = Object.keys(out).sort().map((name) => `${JSON.stringify(name)}:${JSON.stringify(out[name])}`);
writeFileSync(process.argv[2]!, `{\n${lines.join(",\n")}\n}\n`);
