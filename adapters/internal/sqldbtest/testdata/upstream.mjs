// Writes upstream.json: the statements that `auth migrate` of the TypeScript
// version runs for the schema in ../schema.go. The Go tests compare their plan
// with it, so they do not need Node.
//
//	npm install --ignore-scripts better-auth@1.7.32 kysely pg mysql2 tedious tarn
//	eval "$(scripts/testdb.sh env)" && node upstream.mjs upstream.json
//
// With --verify <file> it reads statements planned by Go instead, runs them,
// and fails unless the TypeScript version has nothing left to do.
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { DatabaseSync } from "node:sqlite";
import { pathToFileURL } from "node:url";

// Resolve packages from the working directory, not from this repository.
const require = createRequire(pathToFileURL(`${process.cwd()}/`));
const load = (name) => import(pathToFileURL(require.resolve(name)).href);
const { getMigrations } = await load("better-auth/db/migration");
const { Kysely, MssqlDialect, sql } = await load("kysely");
const { default: pg } = await load("pg");
const { default: mysql } = await load("mysql2/promise");
const tedious = (await load("tedious")).default;
const tarn = await load("tarn");

const date = () => new Date();

/** Stage 1 creates the tables, stage 2 adds to them. */
function config(database, generateId, stage, warnings) {
	const later = stage === 2;
	return {
		database,
		advanced: { database: { generateId } },
		logger: { log: (level, message) => level === "warn" && warnings.push(message) },
		rateLimit: { storage: "database" },
		account: { modelName: "accounts", fields: { userId: "user_id" } },
		user: {
			additionalFields: {
				role: { type: "string", required: true, defaultValue: "member" },
				plan: { type: ["free", "pro"], required: false },
				...(later && {
					locale: { type: "string", required: true, defaultValue: "it's", sortable: true },
					banned: { type: "boolean", required: true, defaultValue: false },
					credits: { type: "number", required: true, defaultValue: 0 },
					seenAt: { type: "date", required: true, defaultValue: date },
					username: { type: "string", required: false, unique: true },
					phone: { type: "string", required: false, index: true, sortable: true },
				}),
			},
		},
		plugins: [
			{
				id: "fixture",
				schema: {
					project: {
						fields: {
							slug: { type: "string", unique: true, index: true },
							alias: { type: "string", unique: true, sortable: true },
							label: { type: "string", sortable: true },
							code: { type: "string", index: true },
							issuer: { type: "string", fieldName: "issuer_url" },
							subject: { type: "string" },
							count: { type: "number" },
							total: { type: "number", bigint: true },
							active: { type: "boolean", defaultValue: true },
							seenAt: { type: "date", required: false },
							meta: { type: "json", required: false },
							tags: { type: "string[]" },
							scores: { type: "number[]", required: false },
							status: { type: ["active", "archived"] },
							aVeryLongColumnNameThatOverflowsTheLimitOfIdentifiers: { type: "string", index: true, sortable: true },
						},
						indexes: [
							{ fields: ["issuer", "subject"], unique: true },
							{ fields: ["subject", "count"], name: "project_lookup" },
							...(later ? [{ fields: ["issuer", "total"] }] : []),
						],
					},
					audit: {
						modelName: "audit_log",
						fields: {
							projectId: { type: "string", fieldName: "project_id", references: { model: "project", field: "id" } },
							userEmail: { type: "string", sortable: true, references: { model: "user", field: "email", onDelete: "no action" } },
							at: { type: "date", defaultValue: date },
							...(later && {
								actorId: { type: "string", required: false, fieldName: "actor_id", references: { model: "user", field: "id", onDelete: "set null" } },
							}),
						},
						indexes: [{ fields: ["projectId", "at"] }],
					},
				},
			},
		],
	};
}

const name = () => `ba_node_${randomBytes(8).toString("hex")}`;
const goDSN = /^(.*?):(.*)@tcp\((.*):(\d+)\)\/(\w+)/;

const databases = {
	async postgres(use) {
		const schema = name();
		const admin = new pg.Pool({ connectionString: process.env.BETTERAUTH_TEST_POSTGRES });
		await admin.query(`CREATE SCHEMA ${schema}`);
		const pool = new pg.Pool({ connectionString: process.env.BETTERAUTH_TEST_POSTGRES, options: `-c search_path=${schema}` });
		try {
			await use(pool, (s) => pool.query(s));
		} finally {
			await pool.end();
			await admin.query(`DROP SCHEMA ${schema} CASCADE`);
			await admin.end();
		}
	},
	async mysql(use) {
		const [, user, password, host, port] = process.env.BETTERAUTH_TEST_MYSQL.match(goDSN);
		const options = { host, port: Number(port), user, password };
		const database = name();
		const admin = await mysql.createConnection(options);
		await admin.query(`CREATE DATABASE ${database}`);
		const pool = mysql.createPool({ ...options, database });
		try {
			await use(pool, (s) => pool.query(s));
		} finally {
			await pool.end();
			await admin.query(`DROP DATABASE ${database}`);
			await admin.end();
		}
	},
	async sqlite(use) {
		const database = new DatabaseSync(":memory:");
		await use(database, async (s) => database.exec(s));
		database.close();
	},
	async mssql(use) {
		const url = new URL(process.env.BETTERAUTH_TEST_MSSQL);
		const connect = (database) =>
			new Kysely({
				dialect: new MssqlDialect({
					tarn: { ...tarn, options: { min: 0, max: 4 } },
					tedious: {
						...tedious,
						connectionFactory: () =>
							new tedious.Connection({
								server: url.hostname,
								authentication: { type: "default", options: { userName: url.username, password: decodeURIComponent(url.password) } },
								options: { database, port: Number(url.port), trustServerCertificate: true, encrypt: false },
							}),
					},
				}),
			});
		const database = name();
		const admin = connect("master");
		await sql.raw(`CREATE DATABASE ${database}`).execute(admin);
		const db = connect(database);
		try {
			await use({ db, type: "mssql" }, (s) => sql.raw(s).execute(db));
		} finally {
			await db.destroy();
			await sql.raw(`ALTER DATABASE ${database} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE ${database}`).execute(admin);
			await admin.destroy();
		}
	},
};

const split = (compiled) => compiled.split(";\n\n").map((s) => s.replace(/;$/, "")).filter(Boolean);

const verify = process.argv[2] === "--verify" && JSON.parse(readFileSync(process.argv[3], "utf8"));
const out = {};
await Promise.all(
	Object.entries(databases).map(async ([type, open]) => {
		out[type] = {};
		await Promise.all(
			["random", "uuid", "serial"].map(async (ids) => {
				const plans = (out[type][ids] = {});
				await open(async (database, exec) => {
					for (const [stage, key] of [[1, "create"], [2, "alter"]]) {
						const warnings = [];
						const c = config(database, ids === "random" ? undefined : ids, stage, warnings);
						if (verify) {
							for (const s of verify[type][ids][key]) await exec(s);
						} else {
							const plan = await getMigrations(c);
							plans[key] = split(await plan.compileMigrations());
							await plan.runMigrations();
						}
						warnings.length = 0;
						const again = await getMigrations(c);
						const left = split(await again.compileMigrations());
						// Upstream reports its own integer foreign keys as a mismatch.
						const other = warnings.filter((w) => ids !== "serial" || !/Expected string but got int/i.test(w));
						if (left.length || other.length || again.schemaProblems.length) {
							throw new Error(`${type} ${ids} ${key}: not settled: ${[...left, ...other, ...again.schemaProblems].join("\n")}`);
						}
						if (verify) console.log(`ok ${type} ${ids} ${key}`);
					}
				});
			}),
		);
	}),
);
if (!verify) {
	const sorted = {};
	for (const type of Object.keys(databases)) {
		const { random, uuid, serial } = out[type];
		// Without a uuid type, uuid ids are declared like random ones.
		const same = JSON.stringify(random) === JSON.stringify(uuid);
		sorted[type] = { random, ...(!same && { uuid }), serial };
	}
	writeFileSync(process.argv[2], `${JSON.stringify(sorted, null, "\t")}\n`);
}
