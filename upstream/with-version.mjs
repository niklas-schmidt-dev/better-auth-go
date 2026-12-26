#!/usr/bin/env node
// Runs a command in a pnpm project with another Better Auth version.
//
//   node upstream/with-version.mjs <stable|beta|x.y.z> <project> [command...]
//
// The version is resolved through versions.json. When the project is pinned to
// it already, the command runs in place. Otherwise the project is copied to
// upstream/.versions/<project>/<version>, pinned there and installed. From a
// directory inside of the project its node_modules would be found as well. The
// command runs in the copy. BETTER_AUTH_VERSION names the version and PROJECT_DIR
// the original project. Packages from other repositories that belong to the
// behavior, such as better-call, get the version that better-auth requires.
//
//   node upstream/with-version.mjs --pin <version> <project>
//
// changes the pin of the project itself.
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { requiredCompanions } from "./companions.mjs";

const root = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const pin = args[0] === "--pin" && args.shift();
const [wanted, projectArgument, ...command] = args;
if (!wanted || !projectArgument) {
	console.error("usage: with-version.mjs [--pin] <stable|beta|track|x.y.z> <project> [command...]");
	process.exit(2);
}

const versions = JSON.parse(readFileSync(join(root, "versions.json"), "utf8"));
const channel = wanted === "track" ? versions.track : wanted;
const version = versions[channel]?.version ?? channel;
if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$/.test(version)) throw new Error(`"${version}" is not a version`);
const project = resolve(projectArgument);
const anchor = /(&version\s+)(\S+)/;

const run = (cwd, program, programArguments) => {
	const { status, error } = spawnSync(program, programArguments, {
		cwd,
		stdio: "inherit",
		env: { ...process.env, BETTER_AUTH_VERSION: version, PROJECT_DIR: project },
	});
	if (error) throw error;
	if (status !== 0) process.exit(status ?? 1);
};
const setVersion = async (dir) => {
	const file = join(dir, "pnpm-workspace.yaml");
	const text = readFileSync(file, "utf8");
	if (!anchor.test(text)) throw new Error(`${file} has no "&version" anchor`);
	// A version that is not tracked has the packages of its minor release.
	const minor = (v) => v.split(".").slice(0, 2).join(".");
	const tracked = [versions.stable, versions.beta];
	const extra = (tracked.find((v) => v.version === version) ?? tracked.find((v) => minor(v.version) === minor(version)))?.extraPackages ?? [];
	const others = tracked.flatMap((v) => v.extraPackages ?? []).filter((name) => !extra.includes(name));
	const line = (name) => `\n    "${name}": *version`;
	let next = text.replace(anchor, `$1${version}`);
	for (const name of [...extra, ...others]) next = next.replace(line(name), "");
	writeFileSync(file, next.replace(/\n\noverrides:/, `${extra.map(line).join("")}\n\noverrides:`));
	const manifest = join(dir, "package.json");
	const json = JSON.parse(readFileSync(manifest, "utf8"));
	for (const name of others) delete json.dependencies[name];
	for (const name of extra) json.dependencies[name] = "catalog:better-auth";
	const companions = tracked.find((v) => v.version === version)?.companions ?? (await requiredCompanions(version));
	for (const [name, required] of Object.entries(companions)) if (json.dependencies[name]) json.dependencies[name] = required;
	json.dependencies = Object.fromEntries(Object.entries(json.dependencies).sort(([a], [b]) => (a < b ? -1 : 1)));
	writeFileSync(manifest, `${JSON.stringify(json, null, 2)}\n`);
};

const pinned = readFileSync(join(project, "pnpm-workspace.yaml"), "utf8").match(anchor)?.[2];
let dir = project;
if (pin) {
	await setVersion(project);
	run(project, "pnpm", ["install", "--no-frozen-lockfile"]);
} else if (pinned !== version) {
	dir = join(root, ".versions", basename(project), version);
	const modules = join(dir, "node_modules");
	mkdirSync(dir, { recursive: true });
	// Sources are copied, not linked: Node resolves packages from the real path.
	for (const entry of readdirSync(project)) {
		if (["node_modules", "out"].includes(entry)) continue;
		rmSync(join(dir, entry), { recursive: true, force: true });
		cpSync(join(project, entry), join(dir, entry), { recursive: true });
	}
	await setVersion(dir);
	if (existsSync(modules)) run(dir, "pnpm", ["install", "--no-frozen-lockfile", "--prefer-offline", "--silent"]);
	else run(dir, "pnpm", ["install", "--no-frozen-lockfile", "--silent"]);
} else if (!existsSync(join(project, "node_modules"))) {
	run(project, "pnpm", ["install", "--frozen-lockfile", "--silent"]);
}
if (command.length) run(dir, command[0], command.slice(1));
