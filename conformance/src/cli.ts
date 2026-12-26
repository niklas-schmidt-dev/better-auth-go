import { mkdirSync, mkdtempSync, readdirSync, rmdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { availableParallelism, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import { closeDatabases, dropDatabases } from "./database.ts";
import { killAll, listConfigs, reference, resolveProgram } from "./launch.ts";
import { applyKnown, coverage, describe, show, summary, unusedKnown } from "./report.ts";
import { runScenarios } from "./runner.ts";
import { type Scenario, scenarios } from "./scenario.ts";

const usage = `Runs scenarios against the TypeScript server and a candidate and compares both.

  node src/cli.ts [options]

  --candidate <x>   go (builds ./conformance/goserver), reference, or a binary. Default: go
  --filter <text>   only scenarios whose "config/name" contains the text or /matches/ it, or
                    whose file in scenarios/ starts with it, such as core- or core-session.
                    May be repeated
  --database <x>    a postgres:// URL or sqlite. Default: $BETTERAUTH_TEST_POSTGRES, else sqlite
  --workers <n>     configurations tested at the same time
  --shard <i/n>     runs one of n parts, for example 2/3
  --limit <n>       differences shown per scenario. Default: 12
  --require-all     fails when the candidate lacks a configuration or a control endpoint
  --json <file>     writes a machine-readable report
  --coverage        lists endpoints of the manifest that no scenario calls
  --list            prints the scenarios
  --brief           prints only the names of failing scenarios and the summary
  --show            prints every exchange of the reference, to read what a scenario does
  --verbose         prints every scenario, not only failures
`;

const { values: flags } = parseArgs({
	options: {
		candidate: { type: "string", default: "go" },
		filter: { type: "string", multiple: true },
		database: { type: "string" },
		workers: { type: "string" },
		shard: { type: "string" },
		limit: { type: "string", default: "12" },
		json: { type: "string" },
		coverage: { type: "boolean" },
		"require-all": { type: "boolean" },
		list: { type: "boolean" },
		show: { type: "boolean" },
		brief: { type: "boolean" },
		verbose: { type: "boolean" },
		help: { type: "boolean" },
	},
});
if (flags.help) {
	console.log(usage);
	process.exit(0);
}

const here = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const files = new Map<Scenario, string>();
for (const file of readdirSync(join(here, "scenarios")).sort()) {
	if (!file.endsWith(".ts")) continue;
	const before = scenarios.length;
	await import(pathToFileURL(join(here, "scenarios", file)).href);
	for (const s of scenarios.slice(before)) files.set(s, file);
}

const filters = (flags.filter ?? []).map((f) => (f.length > 1 && f.startsWith("/") && f.endsWith("/") ? new RegExp(f.slice(1, -1)) : f));
const matches = (s: Scenario, f: string | RegExp) => (typeof f === "string" ? `${s.config}/${s.name}`.includes(f) || files.get(s)!.startsWith(f) : f.test(`${s.config}/${s.name}`));
let selected = scenarios.filter((s) => !filters.length || filters.some((f) => matches(s, f)));
if (flags.shard) {
	const [part, count] = flags.shard.split("/").map(Number) as [number, number];
	if (!(part >= 1 && part <= count)) throw new Error(`bad shard ${flags.shard}`);
	// Whole configurations, because starting servers is what costs time.
	const configs = [...new Set(selected.map((s) => s.config))];
	selected = selected.filter((s) => configs.indexOf(s.config) % count === part - 1);
}
if (flags.list) {
	for (const [config, list] of Map.groupBy(selected, (s) => s.config)) console.log(`${config}\n${list.map((s) => `  ${s.name}`).join("\n")}`);
	console.log(`\n${selected.length} scenarios`);
	process.exit(0);
}

const duplicate = scenarios.find((s, i) => scenarios.findIndex((o) => o.config === s.config && o.name === s.name) !== i);
if (duplicate) throw new Error(`two scenarios are called ${duplicate.config}/${duplicate.name}`);

const project = process.env.PROJECT_DIR ?? here;
// Several runs may be active, so each has its own directory. Traces of the last
// day stay.
const outputs = join(project, "out", "runs");
mkdirSync(outputs, { recursive: true });
for (const name of readdirSync(outputs)) {
	const path = join(outputs, name);
	if (Date.now() - (statSync(path, { throwIfNoEntry: false })?.mtimeMs ?? Date.now()) > 86_400_000) rmSync(path, { recursive: true, force: true });
}
const output = mkdtempSync(join(outputs, `${new Date().toISOString().slice(11, 19).replaceAll(":", "")}-`));
const directory = mkdtempSync(join(tmpdir(), "conformance-"));
for (const signal of ["SIGINT", "SIGTERM"] as const) {
	process.once(signal, async () => {
		killAll();
		await dropDatabases();
		rmSync(directory, { recursive: true, force: true });
		rmSync(output, { recursive: true, force: true });
		process.exit(130);
	});
}

const began = performance.now();
let failed = true;
try {
	const database = flags.database ?? process.env.BETTERAUTH_TEST_POSTGRES ?? "sqlite";
	const [known, candidate] = await Promise.all([listConfigs(reference), resolveProgram(flags.candidate!, output)]);
	const candidateConfigs = await listConfigs(candidate);
	console.log(`reference: better-auth ${process.env.BETTER_AUTH_VERSION ?? ""}  candidate: ${candidate.name}  database: ${database.split(":")[0]}`);
	const orphan = selected.find((s) => !known.has(s.config));
	if (orphan) throw new Error(`the reference server has no configuration "${orphan.config}"`);

	const results = await runScenarios(selected, {
		candidate,
		candidateConfigs,
		database,
		redis: process.env.BETTERAUTH_TEST_REDIS ?? "",
		directory,
		workers: Number(flags.workers ?? Math.max(2, Math.min(16, Math.floor(availableParallelism() * 0.75)))),
		onResult: (result) => {
			applyKnown(result, project);
			const text = describe(result, Number(flags.limit), flags.verbose === true, flags.brief === true, output);
			if (text) console.log(text);
			if (flags.show && result.traces) console.log(show(result.traces.reference));
		},
	});
	console.log(`\n${summary(results)}\n${((performance.now() - began) / 1000).toFixed(1)} s`);
	if (!filters.length && !flags.shard) for (const line of unusedKnown()) console.log(line);
	if (flags.coverage) console.log(coverage(results, project));
	if (flags.json) {
		writeFileSync(
			flags.json,
			JSON.stringify(results.map((r) => ({ config: r.scenario.config, name: r.scenario.name, roles: r.roles || undefined, outcome: r.outcome, message: r.message, differences: r.differences })), null, 2),
		);
	}
	const bad = ["different", "broken", ...(flags["require-all"] ? ["unsupported"] : [])];
	failed = !results.length || results.some((r) => bad.includes(r.outcome));
} catch (error) {
	console.error((error as Error).message);
} finally {
	killAll();
	await closeDatabases();
	rmSync(directory, { recursive: true, force: true });
	rmSync(join(output, "goserver"), { force: true });
	if (!readdirSync(output).length) rmdirSync(output);
}
process.exit(failed ? 1 : 0);
