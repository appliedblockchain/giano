#!/usr/bin/env node
// `biome ci` over the files git tracks, without submodules (openspec: pr-pipeline-guardrails, D1).
//
//   node scripts/biome-tracked.mjs [biome ci flags…]
//
// CI lints a fresh checkout, which holds only tracked files. A developer's checkout also holds
// untracked build output (typechain types, caches, submodule work trees), so `biome ci .` there
// fails on files CI never sees. The local CI `lint` job runs this instead. No dependencies.

import { execFileSync, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * The files of `git ls-files -s -z` output, without submodules, and without files deleted from the
 * working tree but not yet staged: CI's checkout does not have them either, and Biome would fail
 * on a missing path.
 */
export function trackedFiles(lsFilesStage, exists = existsSync) {
	return [
		...new Set(
			lsFilesStage
				.split("\0")
				.filter(Boolean)
				.filter((l) => !l.startsWith("160000 ")) // gitlinks: submodules
				.map((l) => l.slice(l.indexOf("\t") + 1)),
		),
	].filter((f) => exists(f));
}

if (
	process.argv[1] &&
	resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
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
}
