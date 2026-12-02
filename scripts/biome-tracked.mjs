#!/usr/bin/env node
// `biome ci` over the files git tracks, without submodules (openspec: pr-pipeline-guardrails, D1).
//
//   node scripts/biome-tracked.mjs [biome ci flags…]
//
// CI lints a fresh checkout, which holds only tracked files. A developer's checkout also holds
// untracked build output (typechain types, caches, submodule work trees), so `biome ci .` there
// fails on files CI never sees. The local CI `lint` job runs this instead. No dependencies.

import { execFileSync, spawnSync } from "node:child_process";

export function trackedFiles(lsFilesStage) {
	return lsFilesStage
		.split("\0")
		.filter(Boolean)
		.filter((l) => !l.startsWith("160000 ")) // gitlinks: submodules
		.map((l) => l.slice(l.indexOf("\t") + 1));
}

const files = trackedFiles(
	execFileSync("git", ["ls-files", "-s", "-z"], {
		encoding: "utf8",
		maxBuffer: 64 * 1024 * 1024,
	}),
);
const r = spawnSync(
	"pnpm",
	[
		"exec",
		"biome",
		"ci",
		...process.argv.slice(2),
		"--files-ignore-unknown=true",
		"--no-errors-on-unmatched",
		...files,
	],
	{ stdio: "inherit" },
);
process.exit(r.status ?? 1);
