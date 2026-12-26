import * as api from "better-auth/api";
import * as z from "zod";

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

/** Returns v without undefined members and with sorted keys. */
export function canonical(v: any): any {
	if (Array.isArray(v)) return v.map(canonical);
	if (v && typeof v === "object") {
		return Object.fromEntries(
			Object.entries(v)
				.filter(([, value]) => value !== undefined)
				.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
				.map(([key, value]) => [key, canonical(value)]),
		);
	}
	return v;
}

const isZod = (v: any): v is z.ZodType => !!v && typeof v === "object" && "_zod" in v;

/** Describes a validator as JSON Schema. Behavior JSON Schema cannot express
 * is marked with x- members, so that a change to it shows up in a diff. */
export function describeSchema(schema: unknown): Json | undefined {
	if (!schema) return undefined;
	if (!isZod(schema)) return { "x-validator": "opaque" };
	const out = z.toJSONSchema(schema, {
		io: "input",
		unrepresentable: "any",
		cycles: "ref",
		reused: "inline",
		override: ({ zodSchema, jsonSchema }) => {
			const def = (zodSchema as any)._zod.def;
			delete jsonSchema.description;
			for (const key of ["example", "examples", "title", "deprecated"]) delete (jsonSchema as any)[key];
			const js = jsonSchema as Record<string, unknown>;
			if (def.coerce) js["x-coerce"] = true;
			if (["date", "custom", "transform", "function", "file", "instanceof"].includes(def.type)) js["x-type"] = def.type;
			const refinements = (def.checks ?? []).filter((c: any) => c._zod?.def?.check === "custom").length;
			if (refinements) js["x-refinements"] = refinements;
			if (def.type === "default" && typeof def.defaultValue === "function") delete js.default;
		},
	});
	const { $schema, "~standard": _, ...rest } = out as Record<string, unknown>;
	return canonical(rest);
}

const knownMiddleware = new Map<unknown, string>(
	["sessionMiddleware", "sensitiveSessionMiddleware", "freshSessionMiddleware", "requestOnlySessionMiddleware", "formCsrfMiddleware", "originCheckMiddleware", "optionsMiddleware"]
		.map((name) => [(api as any)[name], name] as const)
		.filter(([value]) => value),
);

export function describeEndpoint(endpoint: any): Json {
	const options = endpoint.options ?? {};
	const metadata = options.metadata ?? {};
	const middleware = (options.use ?? [])
		.map((m: unknown) => knownMiddleware.get(m) ?? "other")
		.filter((name: string) => name !== "optionsMiddleware");
	return canonical({
		path: endpoint.path || null,
		methods: options.method ? [options.method].flat() : ["*"],
		serverOnly: !endpoint.path || metadata.SERVER_ONLY === true ? true : undefined,
		scope: metadata.scope,
		requireHeaders: options.requireHeaders || undefined,
		requireRequest: options.requireRequest || undefined,
		disableBody: options.disableBody || undefined,
		noStore: metadata.noStore || undefined,
		allowedMediaTypes: metadata.allowedMediaTypes ?? options.allowedMediaTypes,
		middleware: middleware.length ? middleware : undefined,
		body: describeSchema(options.body),
		query: describeSchema(options.query),
	});
}

function describeValue(value: unknown): Json | undefined {
	if (typeof value !== "function") return value as Json | undefined;
	let result: unknown;
	try {
		result = (value as () => unknown)();
	} catch {
		return { computed: true };
	}
	if (result instanceof Date && Math.abs(result.getTime() - Date.now()) < 5_000) return { computed: "now" };
	if (typeof result === "number" && Math.abs(result - Date.now()) < 5_000) return { computed: "now-ms" };
	if (["string", "number", "boolean"].includes(typeof result)) return { computed: result as Json };
	return { computed: true };
}

export function describeColumn(field: any): Json {
	return canonical({
		type: Array.isArray(field.type) ? { enum: field.type } : field.type,
		name: undefined,
		// Upstream treats an absent flag as NOT NULL in migrations but does not
		// demand the value on input.
		required: field.required !== false,
		requiredImplicit: field.required === undefined ? true : undefined,
		unique: field.unique || undefined,
		index: field.index || undefined,
		sortable: field.sortable || undefined,
		bigint: field.bigint || undefined,
		hidden: field.returned === false ? true : undefined,
		input: field.input === false ? false : undefined,
		default: describeValue(field.defaultValue),
		onUpdate: describeValue(field.onUpdate),
		references: field.references,
		validateInput: describeSchema(field.validator?.input),
		validateOutput: describeSchema(field.validator?.output),
		transformsInput: field.transform?.input ? true : undefined,
		transformsOutput: field.transform?.output ? true : undefined,
	});
}

export function describeTables(tables: Record<string, any>): Json {
	const out: Record<string, Json> = {};
	for (const [key, table] of Object.entries(tables)) {
		out[key] = canonical({
			name: table.modelName ?? key,
			disableMigrations: table.disableMigrations ?? table.disableMigration ?? undefined,
			columns: Object.fromEntries(
				Object.entries<any>(table.fields).map(([name, field]) => [
					name,
					{ ...(describeColumn(field) as object), ...(field.fieldName && field.fieldName !== name ? { column: field.fieldName } : {}) },
				]),
			),
			indexes: table.indexes?.length ? table.indexes : undefined,
		});
	}
	return canonical(out);
}

export function describeErrors(codes: Record<string, any> | undefined): Json {
	return canonical(
		Object.fromEntries(
			Object.entries(codes ?? {}).map(([key, value]) => {
				if (typeof value === "string") return [key, value];
				return [key, value.code && value.code !== key ? { code: value.code, message: value.message } : value.message];
			}),
		),
	);
}
