#!/usr/bin/env node
// Moves this branch to another Better Auth release.
//
//   node upstream/update.mjs <stable|beta> <version>   a new release of a channel
//   node upstream/update.mjs --track <stable|beta>     the channel this branch follows
//
// Both update versions.json, with the versions of better-call and other packages
// that the release requires, and then everything that depends on it: the packages
// of upstream/extract and conformance, the manifests, and the version named in
// auth.go, README.md and docs/configuration.md.
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { requiredCompanions } from "./companions.mjs";

const root = dirname(fileURLToPath(import.meta.url));
const file = join(root, "versions.json");
const versions = JSON.parse(readFileSync(file, "utf8"));
const [first, second] = process.argv.slice(2);
const channels = ["stable", "beta"];
if (!(first === "--track" ? channels.includes(second) : channels.includes(first) && /^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$/.test(second ?? ""))) {
	console.error("usage: update.mjs <stable|beta> <version> | --track <stable|beta>");
	process.exit(2);
}
const run = (program, ...args) => execFileSync(program, args, { cwd: root, stdio: "inherit" });

const known = new Set(channels.map((channel) => versions[channel].version));
if (first === "--track") versions.track = second;
else {
	const refs = execFileSync("git", ["ls-remote", "https://github.com/better-auth/better-auth", `refs/tags/v${second}`, `refs/tags/v${second}^{}`], { encoding: "utf8" }).trim().split("\n");
	// An annotated tag has a second line with the commit.
	const commit = refs.at(-1).split("\t")[0];
	if (!commit) throw new Error(`upstream has no tag v${second}`);
	versions[first] = { ...versions[first], version: second, commit, companions: await requiredCompanions(second) };
	known.add(second);
}
writeFileSync(file, `${JSON.stringify(versions, null, 2)}\n`);

for (const project of ["extract", "../conformance"]) run("node", join(root, "with-version.mjs"), "--pin", "track", join(root, project));
run(join(root, "extract/run.sh"));

// After a merge, a file may name the version of the other branch.
const tracked = versions[versions.track].version;
for (const name of ["auth.go", "README.md", "docs/configuration.md"]) {
	const path = join(root, "..", name);
	const text = readFileSync(path, "utf8");
	const next = [...known].filter((version) => version !== tracked).reduce((t, version) => t.replaceAll(new RegExp(`(?<![\\w.-])${version.replaceAll(".", "\\.")}(?![\\w-]|\\.\\d)`, "g"), tracked), text);
	if (next !== text) writeFileSync(path, next);
}
for (const entry of readdirSync(root)) {
	if (existsSync(join(root, entry, "manifest.json")) && !channels.some((channel) => versions[channel].version === entry)) rmSync(join(root, entry), { recursive: true });
}
