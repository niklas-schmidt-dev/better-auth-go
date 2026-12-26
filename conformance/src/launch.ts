import { type ChildProcess, spawn } from "node:child_process";
import { constants, copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { send } from "./transport.ts";

const here = resolve(dirname(fileURLToPath(import.meta.url)), "..");

/** How to start a server: a program and its leading arguments. */
export type Program = { name: string; command: string[]; cwd: string };

export const reference: Program = { name: "reference", command: [process.execPath, "--disable-warning=ExperimentalWarning", join(here, "reference/server.ts")], cwd: here };

/** Resolves --candidate: "reference", "go", or the path of a binary. */
export async function resolveProgram(candidate: string, output: string): Promise<Program> {
	if (candidate === "reference") return { ...reference, name: "reference (second copy)" };
	if (candidate !== "go") return { name: candidate, command: [resolve(candidate)], cwd: process.cwd() };
	// PROJECT_DIR points at the original when with-version.mjs runs a copy.
	const project = process.env.PROJECT_DIR ?? here;
	const source = join(project, "goserver");
	if (!existsSync(source) || !readdirSync(source).some((f) => f.endsWith(".go"))) {
		throw new Error(`${source} contains no Go files yet. Use --candidate reference to check the harness itself.`);
	}
	const binary = join(output, "goserver");
	const race = !!process.env.CONFORMANCE_RACE;
	// The go command leaves a program alone that is up to date, which saves
	// linking it. Every run works on a copy, since several may be active.
	const cached = join(project, "out", race ? "goserver-race" : "goserver");
	if (existsSync(cached)) copyFileSync(cached, binary, constants.COPYFILE_FICLONE);
	const go = (...args: string[]) => run(["go", ...args], resolve(project, ".."));
	await go("build", ...(race ? ["-race"] : []), "-tags", "conformance_clock", "-overlay", await clockOverlay(join(project, "out")), "-o", binary, "./conformance/goserver");
	copyFileSync(binary, `${cached}.${process.pid}`, constants.COPYFILE_FICLONE);
	renameSync(`${cached}.${process.pid}`, cached);
	return { name: "go", command: [binary], cwd: project };
}

/** Writes a file unless it has the content already, for parallel runs. */
function ensure(path: string, content: string) {
	if (existsSync(path) && readFileSync(path, "utf8") === content) return;
	writeFileSync(`${path}.${process.pid}`, content);
	renameSync(`${path}.${process.pid}`, path);
}

/** Creates the overlay for go build that gives package time a movable clock.
 * Times lose their monotonic reading, so that differences between two of them
 * follow the clock as well. Timers and deadlines are not affected. */
async function clockOverlay(output: string): Promise<string> {
	// The go command skips directories with a dot when it expands ./...
	const directory = join(output, ".overlay");
	mkdirSync(directory, { recursive: true });
	const root = (await capture(["go", "env", "GOROOT"], resolve(output, "../.."))).trim();
	const original = join(root, "src/time/time.go");
	const source = readFileSync(original, "utf8");
	const patched = source.replace("\nfunc Now() Time {\n", "\nfunc systemNow() Time {\n");
	if (patched === source) throw new Error(`${original} has no function Now that the conformance clock could replace`);
	const files = { "time.go": patched, "conformance.go": conformanceClock };
	for (const [name, content] of Object.entries(files)) ensure(join(directory, name), content);
	const overlay = join(directory, "overlay.json");
	ensure(overlay, JSON.stringify({ Replace: Object.fromEntries(Object.keys(files).map((name) => [join(root, "src/time", name), join(directory, name)])) }, null, 2));
	return overlay;
}

const conformanceClock = `package time

import "sync/atomic"

var conformanceOffset atomic.Int64

// SetConformanceOffset moves the clock of Now.
func SetConformanceOffset(d Duration) { conformanceOffset.Store(int64(d)) }

// Now returns the current local time.
func Now() Time { return systemNow().Round(0).Add(Duration(conformanceOffset.Load())) }
`;

function run(command: string[], cwd: string): Promise<void> {
	return new Promise((done, fail) => {
		const child = spawn(command[0]!, command.slice(1), { cwd, stdio: "inherit" });
		child.on("error", fail);
		child.on("exit", (code) => (code === 0 ? done() : fail(new Error(`${command.slice(0, 2).join(" ")} failed`))));
	});
}

async function capture(command: string[], cwd: string, env: NodeJS.ProcessEnv = process.env): Promise<string> {
	const child = spawn(command[0]!, command.slice(1), { cwd, stdio: ["ignore", "pipe", "inherit"], env });
	let out = "";
	child.stdout.on("data", (chunk) => (out += chunk));
	const code = await new Promise((done, fail) => child.on("error", fail).on("close", done));
	if (code !== 0) throw new Error(`${command.join(" ")} exited with ${code}`);
	return out;
}

/** The configurations a server program knows. */
export async function listConfigs(program: Program): Promise<Set<string>> {
	return new Set(JSON.parse(await capture([...program.command, "--list"], program.cwd, environment())) as string[]);
}

// Servers get no secrets or settings from the caller's shell, and run as in
// production: upstream relaxes several checks in development and test.
// GORACE ends a server built with the race detector at the first race, so that
// the scenario fails.
const environment = () => ({ GORACE: "halt_on_error=1", PATH: process.env.PATH, HOME: process.env.HOME, TMPDIR: process.env.TMPDIR, NODE_ENV: "production", TZ: "UTC", BETTER_AUTH_TELEMETRY: "0", NODE_COMPILE_CACHE: join(here, "node_modules/.cache/compile") }) as Record<string, string>;

const children = new Set<ChildProcess>();
export function killAll() {
	for (const child of children) child.kill("SIGKILL");
}
process.on("exit", killAll);

export type LaunchOptions = { config: string; database: string; redis: string; baseURL: string; secret: string; egress: string };

export class Server {
	readonly program: Program;
	readonly port: number;
	private readonly child: ChildProcess;
	/** The last output, for reports about unexpected failures. */
	readonly log: string[];

	private constructor(program: Program, port: number, child: ChildProcess, log: string[]) {
		this.program = program;
		this.port = port;
		this.child = child;
		this.log = log;
	}

	static start(program: Program, options: LaunchOptions): Promise<Server> {
		const flags = ["--config", options.config, "--port", "0", "--database", options.database, "--redis", options.redis, "--base-url", options.baseURL, "--secret", options.secret, "--egress", options.egress];
		const child = spawn(program.command[0]!, [...program.command.slice(1), ...flags], { cwd: program.cwd, stdio: ["pipe", "pipe", "pipe"], env: environment() });
		children.add(child);
		const log: string[] = [];
		const keep = (text: string) => {
			log.push(...text.split("\n").filter(Boolean));
			if (log.length > 200) log.splice(0, log.length - 200);
		};
		return new Promise((done, fail) => {
			const timer = setTimeout(() => {
				child.kill("SIGKILL");
				fail(new Error(`${program.name} (${options.config}) did not start within 60 s\n${log.join("\n")}`));
			}, 60_000);
			let pending = "";
			child.stdout!.setEncoding("utf8").on("data", (chunk: string) => {
				pending += chunk;
				for (let end = pending.indexOf("\n"); end >= 0; end = pending.indexOf("\n")) {
					const line = pending.slice(0, end);
					pending = pending.slice(end + 1);
					if (line.startsWith('{"ready":true')) {
						clearTimeout(timer);
						done(new Server(program, JSON.parse(line).port, child, log));
					} else keep(line);
				}
			});
			child.stderr!.setEncoding("utf8").on("data", keep);
			child.on("error", fail);
			child.on("exit", (code) => {
				children.delete(child);
				clearTimeout(timer);
				fail(new Error(`${program.name} (${options.config}) exited with ${code}\n${log.join("\n")}`));
			});
		});
	}

	/** Calls a control endpoint. Status 501 means the server does not have it. */
	async control(path: string, body?: unknown): Promise<{ status: number; headers: [string, string][]; text: string }> {
		const reply = await send(this.port, body === undefined ? "GET" : "POST", `/__test/${path}`, { host: "localhost", "content-type": "application/json" }, body === undefined ? undefined : JSON.stringify(body));
		return { status: reply.status, headers: reply.headers, text: reply.body.toString("utf8") };
	}

	async stop() {
		if (this.child.exitCode !== null) return;
		const exited = new Promise((done) => this.child.once("exit", done));
		this.child.kill("SIGTERM");
		const timer = setTimeout(() => this.child.kill("SIGKILL"), 5_000);
		await exited;
		clearTimeout(timer);
	}
}
