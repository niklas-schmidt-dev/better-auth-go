import { randomBytes } from "node:crypto";
import { rmSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import pg from "pg";

/** A private database for one group of servers, with direct access for the
 * scenarios. */
export interface Database {
	readonly dialect: "postgres" | "sqlite";
	readonly url: string;
	query(sql: string, parameters?: unknown[]): Promise<Record<string, unknown>[]>;
	truncate(): Promise<void>;
	snapshot(): Promise<Record<string, Record<string, unknown>[]>>;
	/** Tables, columns, indexes and constraints as the server created them. */
	structure(): Promise<unknown>;
	drop(): Promise<void>;
}

const quote = (name: string) => `"${name.replaceAll('"', '""')}"`;
const plain = (row: Record<string, unknown>) => Object.fromEntries(Object.entries(row).map(([key, value]) => [key, value instanceof Date ? value.toISOString() : value]));

export async function createDatabase(kind: string, directory: string): Promise<Database> {
	const name = `conformance_${randomBytes(6).toString("hex")}`;
	const database = kind.startsWith("postgres") ? await createPostgres(kind, name) : new SQLite(`${directory}/${name}.db`);
	open.add(database);
	return database;
}

let admin: pg.Pool | undefined;
const open = new Set<Database>();

/** Drops what is left when a run is interrupted. */
export const dropDatabases = () => Promise.allSettled([...open].map((database) => database.drop()));

async function createPostgres(base: string, schema: string): Promise<Database> {
	admin ??= new pg.Pool({ connectionString: base, max: 8 });
	await admin.query(`CREATE SCHEMA ${schema}`);
	const url = new URL(base);
	url.searchParams.set("options", `-csearch_path=${schema}`);
	return new Postgres(admin, url.toString().replaceAll("+", "%20"), schema);
}

export async function closeDatabases() {
	await admin?.end();
	admin = undefined;
}

class Postgres implements Database {
	readonly dialect = "postgres";
	readonly url: string;
	private readonly pool: pg.Pool;
	private readonly schema: string;
	private names: string[] | undefined;

	constructor(pool: pg.Pool, url: string, schema: string) {
		this.pool = pool;
		this.url = url;
		this.schema = schema;
	}

	async query(sql: string, parameters: unknown[] = []) {
		const client = await this.pool.connect();
		try {
			await client.query(`SET search_path TO ${this.schema}`);
			return (await client.query(sql, parameters)).rows.map(plain);
		} finally {
			client.release();
		}
	}

	private async tables() {
		this.names ??= (await this.pool.query("SELECT tablename FROM pg_tables WHERE schemaname = $1 ORDER BY 1", [this.schema])).rows.map((r) => r.tablename as string);
		return this.names;
	}

	async truncate() {
		const tables = await this.tables();
		if (tables.length) await this.pool.query(`TRUNCATE ${tables.map((t) => `${this.schema}.${quote(t)}`).join(", ")} RESTART IDENTITY CASCADE`);
	}

	async snapshot() {
		const tables = await this.tables();
		const rows = await Promise.all(tables.map((t) => this.pool.query(`SELECT * FROM ${this.schema}.${quote(t)}`)));
		return Object.fromEntries(tables.map((t, i) => [t, rows[i]!.rows.map(plain)]));
	}

	async structure() {
		const strip = (text: string) => text.replaceAll(`${this.schema}.`, "");
		const columns = await this.pool.query("SELECT table_name, column_name, data_type, is_nullable, column_default, is_identity FROM information_schema.columns WHERE table_schema = $1", [this.schema]);
		const indexes = await this.pool.query("SELECT tablename, indexname, indexdef FROM pg_indexes WHERE schemaname = $1", [this.schema]);
		const constraints = await this.pool.query(
			"SELECT c.conrelid::regclass::text AS tablename, c.conname, pg_get_constraintdef(c.oid) AS definition FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace WHERE n.nspname = $1 AND c.contype <> 'n'",
			[this.schema],
		);
		const out: Record<string, any> = {};
		const table = (name: string) => (out[strip(name).replaceAll('"', "")] ??= { columns: {}, indexes: {}, constraints: {} });
		for (const c of columns.rows) {
			table(c.table_name).columns[c.column_name] = { type: c.data_type, nullable: c.is_nullable === "YES", default: c.column_default === null ? null : strip(c.column_default), identity: c.is_identity === "YES" };
		}
		for (const i of indexes.rows) table(i.tablename).indexes[i.indexname] = strip(i.indexdef);
		for (const c of constraints.rows) table(c.tablename).constraints[c.conname] = strip(c.definition);
		return out;
	}

	async drop() {
		open.delete(this);
		await this.pool.query(`DROP SCHEMA IF EXISTS ${this.schema} CASCADE`);
	}
}

class SQLite implements Database {
	readonly dialect = "sqlite";
	readonly url: string;
	private readonly file: string;
	private readonly db: DatabaseSync;

	constructor(file: string) {
		this.file = file;
		this.url = `sqlite:${file}`;
		this.db = new DatabaseSync(file);
		this.db.exec("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = OFF");
	}

	async query(sql: string, parameters: unknown[] = []) {
		const values = parameters.map((p) => (p instanceof Date ? p.toISOString() : typeof p === "boolean" ? Number(p) : p));
		// Postgres placeholders with positions work as ?1 here.
		return this.db.prepare(sql.replace(/\$(\d+)/g, "?$1")).all(...(values as any[])).map((row) => ({ ...row }));
	}

	private tables() {
		return this.db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY 1").all().map((r) => r.name as string);
	}

	async truncate() {
		this.db.exec(`BEGIN IMMEDIATE; ${this.tables().map((t) => `DELETE FROM ${quote(t)};`).join(" ")} COMMIT`);
	}

	async snapshot() {
		return Object.fromEntries(this.tables().map((t) => [t, this.db.prepare(`SELECT * FROM ${quote(t)}`).all().map((row) => ({ ...row }))]));
	}

	async structure() {
		return Object.fromEntries(
			this.tables().map((t) => [
				t,
				{
					columns: Object.fromEntries(this.db.prepare(`PRAGMA table_info(${quote(t)})`).all().map((c) => [c.name as string, { type: String(c.type).toLowerCase(), nullable: !c.notnull, default: c.dflt_value, primaryKey: !!c.pk }])),
					indexes: Object.fromEntries(this.db.prepare("SELECT name, sql FROM sqlite_master WHERE type = 'index' AND tbl_name = ? AND sql IS NOT NULL").all(t).map((i) => [i.name as string, i.sql])),
					references: this.db.prepare(`PRAGMA foreign_key_list(${quote(t)})`).all().map((f) => `${f.from} -> ${f.table}.${f.to} on delete ${f.on_delete}`).sort(),
				},
			]),
		);
	}

	async drop() {
		open.delete(this);
		this.db.close();
		for (const suffix of ["", "-wal", "-shm"]) rmSync(this.file + suffix, { force: true });
	}
}
