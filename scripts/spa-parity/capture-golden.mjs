#!/usr/bin/env node
// Record what the SPA entrypoints render for every fixture: the golden output parity.test.mjs
// holds them to. Two sources:
//
//   node scripts/spa-parity/capture-golden.mjs [<rev>]            the entrypoint of a git
//                                                                 revision (default: main)
//   node scripts/spa-parity/capture-golden.mjs --worktree <label> the working tree's entrypoint
//
// A revision keeps a golden reproducible after the scripts have changed, and is how a rewrite is
// held to what it replaces. --worktree is for a change of behaviour: the new entrypoint is the
// reference, the label says which change recorded it, and the diff of the goldens is what gets
// reviewed. Both run in the legacy layout (nginx:1.27-alpine with jq), not the hardened one the
// test uses.
//
// Writes fixtures/<image>/<case>/expected.json.

import { execFileSync } from "node:child_process";
import {
	mkdirSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { IMAGES } from "./collect-envs.mjs";
import { ROOT, render } from "./render.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const worktree = process.argv[2] === "--worktree";
if (worktree && !process.argv[3]) {
	console.error("--worktree needs a label, e.g. the name of the change");
	process.exit(2);
}
const rev = worktree
	? `worktree: ${process.argv[3]}`
	: (process.argv[2] ?? "main");

function checkoutDockerDir(image) {
	const dir = mkdtempSync(join(tmpdir(), `spa-golden-${image}-`));
	const prefix = `${IMAGES[image]}/docker/`;
	const files = execFileSync(
		"git",
		["ls-tree", "--name-only", `${rev}:${prefix}`],
		{ cwd: ROOT },
	)
		.toString()
		.split("\n")
		.filter(Boolean);
	for (const f of files) {
		writeFileSync(
			join(dir, f),
			execFileSync("git", ["show", `${rev}:${prefix}${f}`], { cwd: ROOT }),
		);
	}
	execFileSync("chmod", ["0755", join(dir, "entrypoint.sh")]);
	return dir;
}

let n = 0;
for (const image of Object.keys(IMAGES)) {
	const dockerDir = worktree ? undefined : checkoutDockerDir(image);
	const base = join(HERE, "fixtures", image);
	for (const name of readdirSync(base).sort()) {
		const env = JSON.parse(readFileSync(join(base, name, "env.json"), "utf8"));
		const r = render({ layout: "legacy", image, env, dockerDir });
		mkdirSync(join(base, name), { recursive: true });
		writeFileSync(
			join(base, name, "expected.json"),
			`${JSON.stringify({ rev, ...r }, null, 2)}\n`,
		);
		console.log(`${image}/${name}: exit ${r.exit}`);
		n++;
	}
	if (dockerDir) rmSync(dockerDir, { recursive: true, force: true });
}
console.log(`captured ${n} goldens from ${rev}`);
