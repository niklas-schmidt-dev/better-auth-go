// Expected results of the validator the JavaScript implementation uses.
// Regenerate with: node bind/testdata/gen.mjs > bind/testdata/golden.json
// UPSTREAM_NPM names a node_modules directory with better-auth installed.
//
// Every entry of schemas has a Go counterpart in golden_test.go under the same
// name. A case is [input, message, output]; input "$undefined" stands for no
// body, message is null for valid input.
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

const npm = process.env.UPSTREAM_NPM ?? path.join(os.homedir(), ".cache/better-auth-go/npm/node_modules");
const load = (p) => import(pathToFileURL(path.join(npm, p)).href);
const z = await load("zod/index.js");
const { runValidation } = await load("better-call/dist/validator.mjs");
const { SafeUrlSchema, RedirectUriSyntaxSchema } = await load("@better-auth/core/dist/utils/redirect-uri.mjs");
const { openAPI } = await load("better-auth/dist/plugins/open-api/index.mjs");
const { betterAuth } = await load("better-auth/dist/index.mjs");
const { createAuthEndpoint } = await load("@better-auth/core/dist/api/index.mjs");

let seed = 3;
const rnd = (n) => ((seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) >>> 8) % n;
const pick = (a) => a[rnd(a.length)];

const values = [null, true, false, 0, 1, -1, 5, 1.5, 9007199254740993, -9007199254740993, 1e300, "", " ", "a", "ab", " Ab ", "abc", "abcdef", "😀", "😀😀", "10", "0x10", " 7 ", "1.5", "true", "false",
	"user@example.com", " User@Example.com", "https://example.com/a?b#c", "http://example.com", " https://exa\nmple.com ", "javascript:alert(1)", "myapp:/cb", "http://localhost/cb", "/path",
	"1.2.3.4", "::1", "::ffff:1.2.3.4", "code", "REPLACE", "add", "email", [], [1], ["a"], ["a", "b"], ["a", 1], [""], [[]], [null], ["user@example.com"], {}, { a: 1 }, { length: "x" }, { b: ["x"] }, { b: "x" }, { b: [1] }];

const scimString = z.string().trim().min(1).max(5);
const schemas = {
	string: z.object({ v: z.string() }),
	stringOptional: z.object({ v: z.string().optional() }),
	stringNullish: z.object({ v: z.string().nullish() }),
	stringNullable: z.object({ v: z.string().nullable() }),
	stringDefault: z.object({ v: z.string().default("/") }),
	stringLimits: z.object({ v: z.string().min(2).max(3) }),
	stringLength: z.object({ v: z.string().length(2) }),
	stringNonempty: z.object({ v: z.string().nonempty("v cannot be empty") }),
	stringMinMessage: z.object({ v: z.string().min(2, "too short").max(3) }),
	stringTrim: z.object({ v: z.string().trim().min(1).max(3) }),
	stringTrimLast: z.object({ v: z.string().min(1).max(3).trim() }),
	stringCase: z.object({ v: z.string().toLowerCase(), w: z.string().toUpperCase().optional() }),
	stringCoerce: z.object({ v: z.coerce.string() }),
	stringCoerceOptional: z.object({ v: z.coerce.string().nonempty("no").optional() }),
	stringParts: z.object({ v: z.string().startsWith("a").endsWith("b").includes("bc") }),
	email: z.object({ v: z.email() }),
	emailMax: z.object({ v: z.email().max(16) }),
	url: z.object({ v: z.url() }),
	urlMin: z.object({ v: z.string().url().min(30).optional() }),
	redirectURI: z.object({ v: RedirectUriSyntaxSchema }),
	safeURL: z.object({ v: SafeUrlSchema }),
	ip: z.object({ v: z.ipv4().optional(), w: z.ipv6().optional() }),
	regex: z.object({ v: z.string().regex(/^0x[a-fA-F0-9]{1,3}$/).length(4) }),
	regexFlags: z.object({ v: z.string().regex(/^a\/[/b]$/i, { message: "bad v" }), w: z.string().regex(/^a\/[/b]$/i).optional() }),
	enum: z.object({ v: z.enum(["code", "add", "remove"]) }),
	enumOptional: z.object({ v: z.enum(["code", "add"]).optional() }),
	enumPipe: z.object({ v: z.string().pipe(z.enum(["code"])).optional() }),
	enumPipeDefault: z.object({ v: z.string().toLowerCase().default("replace").pipe(z.enum(["replace", "add", "remove"])) }),
	literal: z.object({ v: z.literal("code") }),
	literalTrue: z.object({ v: z.literal(true) }),
	literalNumber: z.object({ v: z.literal([1, 5]) }),
	bool: z.object({ v: z.boolean() }),
	boolDefault: z.object({ v: z.boolean().default(true).optional() }),
	boolCoerce: z.object({ v: z.coerce.boolean().optional() }),
	number: z.object({ v: z.number() }),
	numberLimits: z.object({ v: z.number().min(1).max(5) }),
	numberInt: z.object({ v: z.number().int().positive() }),
	numberIntNullable: z.object({ v: z.number().int().positive().nullable().optional() }),
	numberNonnegative: z.object({ v: z.number().int().nonnegative().max(5).default(3) }),
	numberExclusive: z.object({ v: z.number().gt(1).lt(5) }),
	numberCoerce: z.object({ v: z.coerce.number().int().nonnegative().optional() }),
	numberCoerceRequired: z.object({ v: z.coerce.number() }),
	int32: z.object({ v: z.int32() }),
	any: z.object({ v: z.any() }),
	anyOptional: z.object({ v: z.any().optional() }),
	stringOrNumber: z.object({ v: z.union([z.string(), z.number()]) }),
	filterValue: z.object({ v: z.string().or(z.number()).or(z.boolean()).or(z.array(z.string())).or(z.array(z.number())).optional() }),
	never: z.object({ v: z.never({ error: "v cannot be set" }).optional() }),
	date: z.object({ v: z.date() }),
	list: z.object({ v: z.array(z.string()) }),
	listLimits: z.object({ v: z.array(z.string().trim().min(1)).min(1).max(1) }),
	listLiteral: z.object({ v: z.array(z.literal("a")).length(1, "v must contain only a") }),
	listOptional: z.object({ v: z.array(z.email()).optional() }),
	oneOrMany: z.object({ v: z.union([z.string(), z.array(z.string())]) }),
	oneOrManyNonempty: z.object({ v: z.union([z.string(), z.array(z.string()).nonempty()]).optional() }),
	oneOrManyURL: z.object({ v: z.union([RedirectUriSyntaxSchema, z.array(RedirectUriSyntaxSchema).min(1)]).optional() }),
	record: z.object({ v: z.record(z.string(), z.any()) }),
	permissions: z.object({ v: z.record(z.string(), z.array(z.string())).optional() }),
	recordNullable: z.object({ v: z.record(z.string(), z.record(z.string(), z.unknown()).nullable()).optional() }),
	strict: z.object({ a: z.number().optional() }).strict().optional(),
	strictNested: z.object({ v: z.strictObject({ b: z.string().optional() }) }),
	loose: z.object({ a: z.number().optional() }).passthrough(),
	catchall: z.object({ a: z.number().optional() }).catchall(z.array(z.string())),
	record_intersection: z.object({ a: z.number(), b: z.string().nonempty() }).and(z.record(z.string(), z.any())),
	optionalBody: z.object({ a: z.number().optional() }).optional(),
	nested: z.object({ v: z.object({ b: z.array(z.object({ c: scimString })).optional(), d: z.email() }) }),
	embedded: z.object({ a: z.string() }).extend({ b: z.string().optional() }).extend({ a: z.number() }),
	xor: z.object({ role: z.string().optional() }).and(z.xor([z.object({ permission: z.record(z.string(), z.array(z.string())) }), z.object({ permissions: z.record(z.string(), z.array(z.string())) })])),
	union: z.object({ organizationId: z.string().optional() }).and(z.union([z.object({ roleName: z.string().nonempty() }), z.object({ roleId: z.string().nonempty() })])),
	selection: z.union([z.strictObject({ accountId: z.string(), userId: z.string().optional() }), z.strictObject({ useAccountCookie: z.literal(true), userId: z.string().optional() })]),
	unionMessage: z.object({ v: z.union([z.object({ metadata: z.string().min(1) }), z.object({ entityID: z.string().min(1) })], "entityID is required") }),
	refine: z.object({ v: z.string().min(2).refine((s) => s.trim().length > 0, "v cannot be blank"), email: z.email().optional() }).refine((o) => !!o.email, { message: "Email is required", path: ["email"] }),
	refineList: z.object({ v: z.array(z.string()).max(2).refine((l) => new Set(l).size === l.length, { message: "duplicates" }).refine((l) => !l.includes("b"), { message: "no b" }) }),
	signUp: z.object({
		name: z.string(), email: z.email(), password: z.string().nonempty(), image: z.string().optional(), callbackURL: z.string().optional(), rememberMe: z.boolean().optional(),
	}).and(z.record(z.string(), z.any())),
	order: z.object({ z: z.string(), a: z.string(), m: z.array(z.number()), k: z.object({ z: z.number(), a: z.number() }) }),
};

const objects = {
	strict: [{}, { a: 1 }, { x: 1 }, { a: "x", x: 1 }, { a: 1, x: 1, y: 2 }, { __proto__x: 1 }],
	loose: [{}, { a: 1, x: { y: 1 } }, { a: "x", x: 1 }],
	catchall: [{ a: 1, x: ["a"] }, { x: 1 }, { x: [1], y: null, a: "a" }],
	record_intersection: [{ a: 1, b: "x", c: null }, { a: "1" }, { a: 1, b: "" }, { a: 1 }],
	optionalBody: [{}, { a: 1 }, { a: "1" }],
	nested: [{ v: {} }, { v: { d: "user@example.com" } }, { v: { d: "x", b: [] } }, { v: { d: "user@example.com", b: [{ c: " a " }, { c: "" }, {}, 1, { c: "toolong" }] } }],
	embedded: [{ a: 1 }, { a: "x" }, { a: 1, b: 2 }, { b: "x" }],
	xor: [{}, { role: "admin" }, { permission: {} }, { permissions: { a: ["b"] } }, { permission: {}, permissions: {} }, { permission: 1, permissions: {} }, { permission: { a: "b" } }, { role: 1, permission: {} }, { role: 1 }, { permission: 1, permissions: 1 }],
	union: [{}, { roleName: "a" }, { roleId: "a" }, { roleName: "a", roleId: "b" }, { roleName: "" }, { roleId: "" }, { roleName: "", roleId: "" }, { roleName: 1, roleId: "" }, { organizationId: 1 }, { organizationId: 1, roleName: "" }, { organizationId: "o", roleName: "x", other: 1 }],
	selection: [{}, { accountId: "a" }, { accountId: "a", userId: "u" }, { accountId: "a", x: 1 }, { useAccountCookie: true }, { useAccountCookie: false }, { useAccountCookie: true, x: 1, y: 2 }, { accountId: "a", useAccountCookie: true }, { accountId: 1 }, { userId: "u" }],
	unionMessage: [{}, { v: {} }, { v: { metadata: "" } }, { v: { metadata: "x" } }, { v: { entityID: "x" } }, { v: { metadata: "", entityID: "" } }, { v: { metadata: 1 } }],
	refine: [{ v: "ab", email: "user@example.com" }, { v: "ab" }, { v: " " }, { v: "  " }, { v: " ", email: "x" }, { v: 1 }, { v: "ab", email: "x" }, { v: "ab", email: 1 }],
	refineList: [{ v: ["b", "b"] }, { v: ["a", "a", "a"] }, { v: ["a", 1] }],
	signUp: [{}, { name: "n", email: "user@example.com", password: "p" }, { name: "n", email: "x", password: "" }, { email: "user@example.com" }, { name: 1, email: 1, password: 1, image: null, rememberMe: "true" }, { name: "n", email: "user@example.com", password: "p", extra: { a: [1] }, n: null }],
	order: [{}, { z: 1, a: 1, m: ["x", 1, null], k: { z: "x" } }, { a: "x", z: "x", m: [], k: { a: 1, z: 1 } }, { k: null }],
	stringCase: [{ v: "ÀB", w: "ß" }],
	stringParts: [{ v: "abcb" }, { v: "xbcb" }, { v: "x" }, { v: "ab" }],
	regex: [{ v: "0x1f" }, { v: "0x1" }, { v: "0xg" }, { v: "0x1234" }],
	regexFlags: [{ v: "A/B", w: "a//" }, { v: "x", w: "x" }],
	ip: values.map((w) => ({ w })),
	int32: [{ v: 2147483647 }, { v: 2147483648 }, { v: -2147483649 }, { v: 1.5 }, { v: 1e20 }],
	recordNullable: [{ v: { a: null, b: {}, c: { d: null } } }, { v: { a: 1 } }],
	list: [{ v: ["a", 1, null, "b", {}] }],
	record: [{ v: { b: 1, a: null } }],
	permissions: [{ v: { user: ["create", 1], b: "x", a: null } }],
};
// Go maps have no order, so problems with members that have no field are listed
// by name. Sorted input makes both sides agree.
const sorted = (v) => Array.isArray(v) ? v.map(sorted) : v && typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sorted(v[k])])) : v;
const golden = {};
const seen = new Set();
for (const [name, schema] of Object.entries(schemas)) {
	const inputs = ["$undefined", null, 1, "text", [], ...(objects[name] ?? [])];
	const usesV = JSON.stringify(schema._zod.def.type) && name !== "strict" && schema._zod.def.shape?.v;
	if (usesV) inputs.push({}, ...values.map((v) => ({ v })));
	const samples = (objects[name] ?? [{ v: "ab" }]).filter((o) => o && typeof o === "object");
	for (let i = 0; i < 25 && !usesV; i++) {
		const o = structuredClone(pick(samples));
		const keys = Object.keys(o);
		if (keys.length) o[pick(keys)] = pick(values);
		if (rnd(3) === 0) o[pick(["x", "a", "b", ...keys])] = pick(values);
		inputs.push(o);
	}
	const cases = [];
	seen.clear();
	for (const input of inputs.map(sorted)) {
		const key = JSON.stringify(input);
		if (seen.has(key)) continue;
		seen.add(key);
		const { data, error } = await runValidation({ body: schema }, { body: input === "$undefined" ? undefined : structuredClone(input) });
		cases.push([input, error?.message ?? null, error ? null : (data.body ?? null)]);
	}
	golden[name] = { cases };
}

// The schemas the open-api plugin generates for the same inputs.
const endpoints = Object.fromEntries(Object.entries(schemas).map(([name, body]) => [name, createAuthEndpoint(`/golden/${name}`, { method: "POST", body }, async () => null)]));
const query = z.object({ limit: z.coerce.number().int().meta({ description: "How many" }).optional(), role: z.union([z.string(), z.array(z.string())]).optional() });
endpoints.query = createAuthEndpoint("/golden/query/:id", { method: "GET", query }, async () => null);
const auth = betterAuth({ secret: "x".repeat(32), baseURL: "http://localhost", logger: { disabled: true }, telemetry: { enabled: false }, plugins: [openAPI(), { id: "golden", endpoints }] });
const { paths } = await auth.api.generateOpenAPISchema();
for (const name of Object.keys(schemas)) {
	const { required, content } = paths[`/golden/${name}`].post.requestBody;
	golden[name].required = required;
	golden[name].schema = content["application/json"].schema;
}
const parameters = paths["/golden/query/{id}"].get.parameters;

process.stdout.write(`{"schemas":{\n${Object.entries(golden).map(([name, g]) => `${JSON.stringify(name)}:{"required":${g.required},"schema":${JSON.stringify(g.schema)},"cases":[\n${g.cases.map((c) => JSON.stringify(c)).join(",\n")}\n]}`).join(",\n")}\n},"parameters":${JSON.stringify(parameters)}}\n`);
process.exit(0);
