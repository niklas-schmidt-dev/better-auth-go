import { createHash } from "node:crypto";
import { Browser, type Reply } from "./browser.ts";
import type { Database } from "./database.ts";
import type { Server } from "./launch.ts";
import { settingsOf } from "./settings.ts";
import { decodeBody, type Exchange, parseSetCookie, type Trace } from "./trace.ts";
import type { World } from "./world/index.ts";

export type Scenario = {
	config: string;
	name: string;
	/** Needs two servers on one database: t.first and t.second. */
	interop: boolean;
	run: (t: Context) => Promise<void>;
};

export const scenarios: Scenario[] = [];

/** Registers a scenario for one named server configuration. */
export function scenario(config: string, name: string, run: (t: Context) => Promise<void>) {
	scenarios.push({ config, name, interop: false, run });
}

/** Registers a scenario in which one server continues what another began. */
export function interop(config: string, name: string, run: (t: Context) => Promise<void>) {
	scenarios.push({ config, name: `interop: ${name}`, interop: true, run });
}

/** The server lacks an optional part of the test contract. */
export class Unsupported extends Error {}
/** The server did not behave as the scenario expects. */
export class Unexpected extends Error {}

const units = { ms: 1, s: 1_000, m: 60_000, h: 3_600_000, d: 86_400_000 } as const;
export function milliseconds(text: string): number {
	const [, amount, unit] = text.match(/^(\d+)(ms|s|m|h|d)$/) ?? [];
	if (!unit) throw new Error(`bad duration ${text}`);
	return Number(amount) * units[unit as keyof typeof units];
}

export type Message = Record<string, any> & { type: string };

/** Everything a scenario may touch. One instance serves one run against one
 * server, or against a pair of servers for interop. */
export class Context {
	readonly world: World;
	readonly db: ScenarioDatabase;
	readonly baseURL: string;
	readonly basePath: string;
	readonly secret: string;
	private readonly servers: Server[];
	private readonly trace: Trace;
	private readonly ip: string;
	private offset = 0;
	private taken = new Set<number>();

	/** With one server, that server takes both interop roles. */
	constructor(scenario: Scenario, servers: Server[], world: World, database: Database | undefined) {
		const settings = settingsOf(scenario.config);
		this.baseURL = settings.baseURL;
		this.basePath = settings.basePath;
		this.secret = settings.secret;
		this.servers = servers;
		this.world = world;
		this.db = new ScenarioDatabase(database);
		// Rate limits count per address and may outlive a reset.
		const hash = createHash("sha256").update(`${scenario.config}/${scenario.name}`).digest();
		this.ip = `10.${hash[0]}.${hash[1]}.${hash[2]! % 254 + 1}`;
		this.trace = { startedAt: this.now(), finishedAt: 0, steps: [], outgoing: [], outbox: [], database: {} };
		world.reset(this.now);
	}

	private server(role: number): Server {
		return this.servers[role] ?? this.servers[0]!;
	}

	/** The time on the servers' clock. */
	now = () => Date.now() + this.offset;

	/** The server that acts, and for interop the one that takes over. */
	get first() {
		return { browser: () => this.browser(0), call: (name: string, input?: CallInput) => this.call(name, input, 0) };
	}
	get second() {
		return { browser: () => this.browser(1), call: (name: string, input?: CallInput) => this.call(name, input, 1), take: (browser: Browser) => browser.clone({ port: this.server(1).port }) };
	}

	browser(server = 0): Browser {
		return new Browser({ port: this.server(server).port, baseURL: this.baseURL, basePath: this.basePath, ip: this.ip, now: this.now, record: (exchange) => void this.trace.steps.push(exchange) });
	}

	/** Sends requests at the same time. Which of them gets which answer is chance, so
	 * the trace has the exchanges in the order of their status. */
	async parallel(requests: (() => Promise<Reply>)[]): Promise<Reply[]> {
		const first = this.trace.steps.length;
		const replies = await Promise.all(requests.map((request) => request()));
		const status = (step: (typeof this.trace.steps)[number]) => ("response" in step ? step.response.status : 0);
		this.trace.steps.push(...this.trace.steps.splice(first).sort((a, b) => status(a) - status(b)));
		return replies;
	}

	/** Calls a server-side operation (auth.api.name) that HTTP does not expose. */
	async call(name: string, input: CallInput = {}, server = 0): Promise<Reply> {
		const startedAt = this.now();
		const reply = await this.server(server).control("call", { name, ...input });
		if (reply.status === 501) throw new Unsupported("calling operations by name");
		const contentType = reply.headers.find(([name]) => name === "content-type")?.[1] ?? "";
		const body: any = decodeBody(contentType, reply.text);
		if (body?.testError) throw new Unexpected(`${name}: ${body.testError}`);
		const cookies = reply.headers.filter(([name]) => name === "set-cookie").map(([, value]) => parseSetCookie(value));
		const headers = Object.fromEntries(reply.headers.filter(([name]) => name !== "set-cookie"));
		this.trace.steps.push({
			kind: "http",
			label: `call ${name}`,
			startedAt,
			request: { method: "CALL", url: name, headers: {}, body: { body: input.body, query: input.query, params: input.params } },
			// Transport headers of the control endpoint say nothing about the operation.
			response: { status: reply.status, headers: {}, cookies, body },
		} satisfies Exchange);
		return { status: reply.status, headers: new Headers(headers), body, text: reply.text, location: headers.location ?? null, cookies };
	}

	/** Moves the servers' clock forward, for example by "8d". */
	async advance(duration: string) {
		this.offset += milliseconds(duration);
		for (const server of this.servers) {
			const reply = await server.control("clock", { offset: this.offset });
			if (reply.status === 501) throw new Unsupported("clock control");
			if (reply.status !== 200) throw new Error(`clock: ${reply.status} ${reply.text}`);
		}
	}

	async outbox(): Promise<Message[]> {
		return (await Promise.all(this.servers.map(async (s) => JSON.parse((await s.control("outbox")).text) as Message[]))).flat();
	}

	/** Waits for the next 30 seconds of one-time codes if the current ones are
	 * about to end. Otherwise two codes of a scenario may be equal on one server
	 * and differ on the other. */
	async freshCodes() {
		const left = 30_000 - (this.now() % 30_000);
		if (left < 6_000) await new Promise((done) => setTimeout(done, left + 20));
	}

	/** The next message of a type, waiting for servers that send in the
	 * background. */
	async mail(type: string, matches: (message: Message) => boolean = () => true): Promise<Message> {
		const deadline = Date.now() + 3_000;
		for (;;) {
			const box = await this.outbox();
			const index = box.findIndex((m, i) => !this.taken.has(i) && m.type === type && matches(m));
			if (index >= 0) {
				this.taken.add(index);
				return box[index]!;
			}
			if (Date.now() > deadline) throw new Unexpected(`no ${type} message was sent; got ${JSON.stringify(box.map((m) => m.type))}`);
			await new Promise((done) => setTimeout(done, 15));
		}
	}

	/** Adds a value to what is compared between the servers. */
	observe(label: string, value: unknown) {
		this.trace.steps.push({ kind: "observation", label, startedAt: this.now(), value });
	}

	/** Stops the scenario unless the server did what the scenario is about. */
	check(condition: unknown, message: string) {
		if (!condition) throw new Unexpected(message);
	}

	/** Checks the status of a raw reply and returns it. */
	status(reply: Reply, expected: number): Reply {
		this.check(reply.status === expected, `expected status ${expected}, got ${reply.status}: ${reply.text.slice(0, 300)}`);
		return reply;
	}

	/** Unwraps a result of the official client. */
	data(result: { data: any; error: any }): any {
		this.check(!result.error, `the client got an error: ${JSON.stringify(result.error)}`);
		return result.data;
	}

	/** Unwraps an expected error of the official client. */
	error(result: { data: any; error: any }, code?: string, status?: number): any {
		this.check(result.error, `the client got no error but ${JSON.stringify(result.data)}`);
		if (code !== undefined) this.check(result.error.code === code, `expected ${code}, got ${JSON.stringify(result.error)}`);
		if (status !== undefined) this.check(result.error.status === status, `expected status ${status}, got ${JSON.stringify(result.error)}`);
		return result.error;
	}

	async finish(failure?: string): Promise<Trace> {
		this.trace.outbox = await this.outbox();
		this.trace.database = (await this.db.snapshot()) ?? {};
		this.trace.outgoing = this.world.requests;
		this.trace.finishedAt = this.now();
		if (this.offset) this.trace.finishedAt -= this.offset;
		this.trace.failure = failure;
		return this.trace;
	}

	/** Creates a user with the password "password1234" and a session. */
	async signUp(browser: Browser, email = "ada@example.com", name = "Ada Lovelace", extra: Record<string, unknown> = {}): Promise<{ user: any; token: string }> {
		return this.data(await browser.client.signUp.email({ email, password, name, ...extra }));
	}
}

export const password = "password1234";

export type CallInput = { body?: unknown; query?: unknown; params?: unknown; headers?: Record<string, string> };

/** Direct access to rows, to set up states that take long to reach. */
export class ScenarioDatabase {
	private readonly database: Database | undefined;

	constructor(database: Database | undefined) {
		this.database = database;
	}

	private get open(): Database {
		if (!this.database) throw new Error("this configuration has no database");
		return this.database;
	}

	async rows(table: string, where: Record<string, unknown> = {}): Promise<any[]> {
		const keys = Object.keys(where);
		return this.open.query(`SELECT * FROM "${table}"${keys.length ? ` WHERE ${keys.map((k, i) => `"${k}" = $${i + 1}`).join(" AND ")}` : ""}`, Object.values(where));
	}

	async row(table: string, where: Record<string, unknown> = {}): Promise<any> {
		return (await this.rows(table, where))[0];
	}

	async update(table: string, set: Record<string, unknown>, where: Record<string, unknown>) {
		const names = Object.keys(set);
		const keys = Object.keys(where);
		await this.open.query(
			`UPDATE "${table}" SET ${names.map((n, i) => `"${n}" = $${i + 1}`).join(", ")} WHERE ${keys.map((k, i) => `"${k}" = $${names.length + i + 1}`).join(" AND ")}`,
			[...Object.values(set), ...Object.values(where)],
		);
	}

	async delete(table: string, where: Record<string, unknown>) {
		const keys = Object.keys(where);
		await this.open.query(`DELETE FROM "${table}" WHERE ${keys.map((k, i) => `"${k}" = $${i + 1}`).join(" AND ")}`, Object.values(where));
	}

	structure() {
		return this.open.structure();
	}

	snapshot() {
		return this.database?.snapshot();
	}
}
