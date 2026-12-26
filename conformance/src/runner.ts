import { randomBytes } from "node:crypto";
import { Redis } from "ioredis";
import { compareTraces, type Difference } from "./compare.ts";
import { createDatabase, type Database } from "./database.ts";
import { type Program, reference, Server } from "./launch.ts";
import { Context, type Scenario, Unexpected, Unsupported } from "./scenario.ts";
import { settingsOf } from "./settings.ts";
import type { Trace } from "./trace.ts";
import { World } from "./world/index.ts";

export type Result = {
	scenario: Scenario;
	/** Which server took which role; empty for scenarios with one server. */
	roles: string;
	outcome: "equal" | "different" | "broken" | "unsupported";
	differences: Difference[];
	message?: string;
	traces?: { reference: Trace; candidate: Trace };
	/** What the candidate printed during the scenario. */
	log?: string[];
	milliseconds: number;
};

export type RunOptions = {
	candidate: Program;
	candidateConfigs: Set<string>;
	database: string;
	redis: string;
	directory: string;
	workers: number;
	onResult: (result: Result) => void;
};

/** Servers that share one database and one fake internet. */
class Group {
	readonly servers: Server[];
	readonly world: World;
	readonly database: Database | undefined;
	private readonly redis: Redis | undefined;
	private readonly prefix: string;

	private constructor(servers: Server[], world: World, database: Database | undefined, redis: Redis | undefined, prefix: string) {
		this.servers = servers;
		this.world = world;
		this.database = database;
		this.redis = redis;
		this.prefix = prefix;
	}

	static async start(config: string, programs: Program[], options: RunOptions): Promise<Group> {
		const settings = settingsOf(config);
		const world = new World();
		await world.start();
		const database = settings.database ? await createDatabase(options.database, options.directory) : undefined;
		const prefix = `conformance:${randomBytes(6).toString("hex")}:`;
		const redis = settings.redis ? new Redis(options.redis) : undefined;
		const servers: Server[] = [];
		const group = new Group(servers, world, database, redis, prefix);
		try {
			// One after the other: the first creates the tables.
			for (const program of programs) {
				servers.push(await Server.start(program, { config, database: database?.url ?? "", redis: settings.redis ? `${options.redis}#${prefix}` : "", baseURL: settings.baseURL, secret: settings.secret, egress: world.url }));
			}
			world.self = { host: new URL(settings.baseURL).host, port: servers[0]!.port };
		} catch (error) {
			await group.stop();
			throw error;
		}
		return group;
	}

	async run(scenario: Scenario, order = this.servers): Promise<Trace> {
		await this.database?.truncate();
		await this.clearRedis();
		for (const server of this.servers) {
			server.log.length = 0;
			const reply = await server.control("reset", {});
			if (reply.status !== 200) throw new Error(`${server.program.name} reset: ${reply.status} ${reply.text}`);
		}
		const context = new Context(scenario, order, this.world, this.database);
		let failure: string | undefined;
		try {
			await scenario.run(context);
		} catch (error) {
			if (error instanceof Unsupported) throw error;
			failure = error instanceof Unexpected ? error.message : `${(error as Error).stack}`;
		}
		return context.finish(failure);
	}

	private async clearRedis() {
		if (!this.redis) return;
		const keys = await this.redis.keys(`${this.prefix}*`);
		if (keys.length) await this.redis.del(...keys);
	}

	async stop() {
		await Promise.all(this.servers.map((s) => s.stop()));
		this.world.stop();
		await this.clearRedis();
		this.redis?.disconnect();
		await this.database?.drop();
	}
}

/** The groups that run the scenarios of one configuration, one at a time. */
type Lane = { config: string; interop: boolean; queue: Scenario[] };

export async function runScenarios(scenarios: Scenario[], options: RunOptions): Promise<Result[]> {
	const results: Result[] = [];
	const report = (result: Result) => {
		results.push(result);
		options.onResult(result);
	};

	// Configurations run in parallel. Large ones are split so that one of them
	// does not decide the total time.
	const queues = [...Map.groupBy(scenarios, (s) => `${s.config}\0${s.interop}`).values()];
	const size = Math.max(4, Math.ceil(scenarios.length / options.workers));
	const lanes: Lane[] = queues.flatMap((queue) => {
		const count = Math.ceil(queue.length / size);
		return Array.from({ length: count }, (_, i) => ({ config: queue[0]!.config, interop: queue[0]!.interop, queue: queue.filter((_, j) => j % count === i) }));
	});
	lanes.sort((x, y) => y.queue.length - x.queue.length);

	const worker = async () => {
		for (let lane = lanes.shift(); lane; lane = lanes.shift()) await runLane(lane, options, report);
	};
	await Promise.all(Array.from({ length: options.workers }, worker));
	return results;
}

async function runLane(lane: Lane, options: RunOptions, report: (result: Result) => void) {
	const { config, queue } = lane;
	const all = (outcome: Result["outcome"], message: string) => {
		for (const scenario of queue) report({ scenario, roles: "", outcome, differences: [], message, milliseconds: 0 });
	};
	if (!options.candidateConfigs.has(config)) return all("unsupported", `the candidate has no configuration "${config}"`);
	if (settingsOf(config).redis && !options.redis) return all("unsupported", "BETTERAUTH_TEST_REDIS is not set");

	// For interop the reference plays both roles on its own.
	const programs = lane.interop ? [[reference], [reference, options.candidate]] : [[reference], [options.candidate]];
	const started = await Promise.allSettled(programs.map((p) => Group.start(config, p, options)));
	const groups = started.flatMap((s) => (s.status === "fulfilled" ? [s.value] : []));
	try {
		const failed = started.find((s) => s.status === "rejected");
		if (failed) return all("broken", String((failed as PromiseRejectedResult).reason?.message ?? failed));
		const [base, other] = groups as [Group, Group];
		for (const scenario of queue) {
			const orders = lane.interop ? [{ roles: "reference, then candidate", order: other.servers }, { roles: "candidate, then reference", order: other.servers.toReversed() }] : [{ roles: "", order: other.servers }];
			const began = performance.now();
			const expected = base.run(scenario);
			expected.catch(() => {});
			for (const { roles, order } of orders) {
				const result: Result = { scenario, roles, outcome: "equal", differences: [], milliseconds: 0 };
				try {
					const [x, y] = await Promise.all([expected, other.run(scenario, order)]);
					result.traces = { reference: x, candidate: y };
					result.log = other.servers.filter((s) => s.program === options.candidate).flatMap((s) => [...s.log]);
					if (x.failure) {
						result.outcome = "broken";
						result.message = `the scenario fails on the reference: ${x.failure}\n${base.servers[0]!.log.slice(-5).join("\n")}`;
					} else {
						result.differences = compareTraces(x, y);
						if (result.differences.some((d) => !d.soft)) result.outcome = "different";
					}
				} catch (error) {
					result.outcome = error instanceof Unsupported ? "unsupported" : "broken";
					result.message = error instanceof Unsupported ? `the candidate does not support ${error.message}` : String((error as Error).stack);
					result.log = other.servers.filter((s) => s.program === options.candidate).flatMap((s) => [...s.log]);
				}
				result.milliseconds = performance.now() - began;
				report(result);
			}
		}
	} finally {
		await Promise.all(groups.map((g) => g.stop()));
	}
}
