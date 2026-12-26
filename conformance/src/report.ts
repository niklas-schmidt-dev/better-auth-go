import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import type { Result } from "./runner.ts";
import type { Trace } from "./trace.ts";

type Known = { scenario: string; where: string; reason: string; used?: boolean };
let known: Known[] | undefined;

/** Turns differences that known-differences.json explains into remarks. */
export function applyKnown(result: Result, project: string) {
	if (!known) {
		const file = join(project, "known-differences.json");
		known = existsSync(file) ? (JSON.parse(readFileSync(file, "utf8")) as Known[]) : [];
	}
	if (result.outcome !== "different") return;
	const name = `${result.scenario.config}/${result.scenario.name}`;
	for (const difference of result.differences) {
		const entry = known.find((k) => glob(k.scenario).test(name) && glob(k.where).test(difference.where));
		if (entry && !difference.soft) {
			entry.used = true;
			difference.soft = true;
			difference.note = `known: ${entry.reason}`;
		}
	}
	if (result.differences.every((d) => d.soft)) result.outcome = "equal";
}

/** Entries of known-differences.json that explained nothing in this run. */
export const unusedKnown = () => (known ?? []).filter((k) => !k.used).map((k) => `known difference that no longer occurs: ${k.scenario}: ${k.where}`);
const glob = (pattern: string) => new RegExp(`^${pattern.split("*").map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`);

const text = (value: unknown) => {
	const out = value === undefined ? "(absent)" : typeof value === "string" ? value : JSON.stringify(value);
	return out.length > 400 ? `${out.slice(0, 400)}... (${out.length} characters)` : out;
};

export function describe(result: Result, limit: number, verbose: boolean, brief: boolean, output: string): string {
	const name = `${result.scenario.config}/${result.scenario.name}${result.roles ? ` (${result.roles})` : ""}`;
	const time = `${Math.round(result.milliseconds)} ms`;
	const hard = result.differences.filter((d) => !d.soft);
	const soft = result.differences.filter((d) => d.soft);
	if (result.outcome === "equal") return verbose ? `equal        ${name}  ${time}${soft.length ? `  (${soft.length} remarks)` : ""}` : "";
	if (result.outcome === "unsupported") return verbose ? `unsupported  ${name}  ${result.message}` : "";
	const lines = [`${result.outcome.padEnd(12)} ${name}`];
	if (brief) return `${lines[0]}  ${hard.length ? `${hard.length} differences, first at ${hard[0]!.where}` : (result.message ?? "").split("\n")[0]}`;
	if (result.message) lines.push(`    ${result.message.replaceAll("\n", "\n    ")}`);
	for (const d of hard.slice(0, limit)) {
		lines.push(`    ${d.where}${d.note ? `  (${d.note})` : ""}`, `      reference: ${text(d.reference)}`, `      candidate: ${text(d.candidate)}`);
	}
	if (hard.length > limit) lines.push(`    and ${hard.length - limit} more`);
	if (result.log?.length) lines.push("    output of the candidate:", ...result.log.slice(-8).map((line) => `      ${text(line)}`));
	if (result.traces) {
		const file = join(output, `${name.replace(/[^\w.-]+/g, "_")}.json`);
		writeFileSync(file, JSON.stringify(result.traces, null, 2));
		lines.push(`    traces: ${file}`);
	}
	return lines.join("\n");
}

export function summary(results: Result[]): string {
	const count = (outcome: Result["outcome"]) => results.filter((r) => r.outcome === outcome).length;
	const steps = results.reduce((n, r) => n + (r.traces?.reference.steps.length ?? 0), 0);
	const configs = Map.groupBy(results, (r) => r.scenario.config);
	const rows = [...configs].sort(([a], [b]) => (a < b ? -1 : 1)).map(([config, list]) => {
		const of = (o: Result["outcome"]) => list.filter((r) => r.outcome === o).length;
		return `${config.padEnd(28)}${String(of("equal")).padStart(6)}${String(of("different")).padStart(11)}${String(of("broken")).padStart(8)}${String(of("unsupported")).padStart(13)}`;
	});
	const missing = [...new Set(results.filter((r) => r.outcome === "unsupported").map((r) => r.message!))];
	return [
		`${"configuration".padEnd(28)}${"equal".padStart(6)}${"different".padStart(11)}${"broken".padStart(8)}${"unsupported".padStart(13)}`,
		...rows,
		"",
		`${results.length} runs, ${steps} exchanges: ${count("equal")} equal, ${count("different")} different, ${count("broken")} broken, ${count("unsupported")} unsupported`,
		...missing.map((m) => `  ${m}`),
	].join("\n");
}

/** Endpoints of the manifest, with the best status any scenario got. */
export function coverage(results: Result[], project: string): string {
	const root = resolve(project, "../upstream");
	const version = process.env.BETTER_AUTH_VERSION ?? pinned(root);
	const file = join(root, version, "manifest.json");
	if (!existsSync(file)) return `no manifest for ${version} in ${readdirSync(root).join(", ")}`;
	const manifest = JSON.parse(readFileSync(file, "utf8"));
	const endpoints = Object.entries<string>(manifest.combined.endpoints).map(([name, text]) => {
		const [methods, ...rest] = text.split(" ");
		const plugin = rest.pop()!;
		const path = rest.join(" ");
		return { name, plugin, path, methods: methods!.split("|"), pattern: new RegExp(`/auth${path.replace(/:\w+/g, "[^/]+").replace(/\*\*/g, ".*")}$`), serverOnly: path.startsWith("("), statuses: new Set<number>() };
	});
	for (const result of results) {
		for (const step of result.traces?.reference.steps ?? []) {
			if (step.kind !== "http") continue;
			const path = step.request.url.split("?")[0]!;
			// Static paths win over ones with parameters.
			const candidates = endpoints.filter((e) => (step.request.method === "CALL" ? e.name === step.request.url : !e.serverOnly && (e.methods.includes(step.request.method) || e.methods.includes("*")) && e.pattern.test(path)));
			candidates.sort((x, y) => x.path.split(":").length - y.path.split(":").length);
			candidates[0]?.statuses.add(step.response.status);
		}
	}
	const never = endpoints.filter((e) => !e.statuses.size);
	const onlyErrors = endpoints.filter((e) => e.statuses.size && ![...e.statuses].some((s) => s < 400));
	const line = (e: (typeof endpoints)[number]) => `  ${e.plugin.padEnd(22)} ${e.name.padEnd(34)} ${e.path}${e.statuses.size ? `  ${[...e.statuses].join(" ")}` : ""}`;
	return [
		`\nendpoints: ${endpoints.length} in the manifest, ${endpoints.length - never.length - onlyErrors.length} succeed in a scenario, ${onlyErrors.length} only fail, ${never.length} never called`,
		...(onlyErrors.length ? ["only failing:", ...onlyErrors.map(line)] : []),
		...(never.length ? ["never called:", ...never.map(line)] : []),
	].join("\n");
}

function pinned(root: string) {
	const versions = JSON.parse(readFileSync(join(root, "versions.json"), "utf8"));
	return versions[versions.track].version as string;
}

/** The exchanges of a trace, one line each. */
export function show(trace: Trace): string {
	const short = (value: unknown, length: number) => {
		const out = value === undefined ? "" : typeof value === "string" ? value : JSON.stringify(value);
		return out.length > length ? `${out.slice(0, length)}...` : out;
	};
	const lines = trace.steps.map((step, i) => {
		if (step.kind === "observation") return `  ${i + 1}. ${step.label}: ${short(step.value, 300)}`;
		const { response, request } = step;
		const location = response.headers.location ? ` -> ${short(response.headers.location, 200)}` : "";
		const cookies = response.cookies.length ? ` [${response.cookies.map((c) => `${c.name}${c.attributes["max-age"] === "0" ? " cleared" : ""}`).join(", ")}]` : "";
		return `  ${i + 1}. ${step.label} ${short(request.body, 160)}\n       ${response.status} ${short(response.body, 300)}${location}${cookies}`;
	});
	for (const e of trace.outgoing) lines.push(`  outgoing ${e.label} ${short(e.request.headers, 200)} ${short(e.request.body, 300)} -> ${e.response.status}`);
	for (const message of trace.outbox) lines.push(`  outbox ${short(message, 200)}`);
	return lines.join("\n");
}
