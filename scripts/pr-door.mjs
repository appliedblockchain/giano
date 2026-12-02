#!/usr/bin/env node
// One-way / two-way door classifier (openspec: pr-pipeline-guardrails, design D8).
//
//   node scripts/pr-door.mjs classify [<PR>] [--json]   from the PR on GitHub, or from this branch vs origin/main
//   node scripts/pr-door.mjs label <PR>                 classify and set door:one-way or door:two-way
//
// A one-way door is a change that can't easily be reverted. It needs a human reviewer before the PR
// leaves draft. Everything else is a two-way door, reviewed by AI only. The rules are path-based and
// live in RULES; add to them as cases appear. No dependencies.

import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const LABELS = { "one-way": "door:one-way", "two-way": "door:two-way" };

/** Each rule: an id, why it is one-way, and path prefixes (or exact paths) that match it. */
export const RULES = [
	{
		id: "db-migration",
		why: "database migrations are applied to live data",
		paths: ["services/wallet-api/migrations/"],
	},
	{
		id: "contracts",
		why: "contract code and releases set bytecode, CREATE2 addresses and upgrade layouts",
		paths: [
			"packages/contracts/src/",
			"packages/contracts/releases/",
			"packages/contracts/storage-layout/",
			"packages/contracts/deployments/",
			"packages/contracts/address-overrides.json",
			"packages/contracts/release-fingerprints.ts",
		],
	},
	{
		id: "wire-format",
		why: "deployed clients already speak this wire format",
		paths: ["services/wallet-api/openapi/", "packages/wallet-transport/src/"],
	},
	{
		id: "infrastructure",
		why: "infrastructure and deploy configuration change real environments",
		paths: [
			"infra/",
			"deploy/helm/",
			"deploy/chains/",
			".github/workflows/release.yml",
			".github/workflows/deploy.yml",
		],
	},
];

export const MAJOR_RELEASE = {
	id: "major-release",
	why: "a published npm version can't be unpublished",
};

const matches = (path, p) =>
	p.endsWith("/") ? path.startsWith(p) : path === p;

/** Whether a changeset's text bumps any package by `major`. */
export function changesetIsMajor(text) {
	const front = text.match(/^---\r?\n([\s\S]*?)\r?\n---/);
	return !!front && /:\s*['"]?major['"]?\s*$/m.test(front[1]);
}

/**
 * Classify a PR. `files`: its changed paths. `changesets`: the text of each changeset file it adds or
 * changes. Returns `{ door, reasons: [{ id, why, files }] }`.
 */
export function classifyDoor({ files, changesets = [] }) {
	const reasons = [];
	for (const rule of RULES) {
		const hit = files.filter((f) => rule.paths.some((p) => matches(f, p)));
		if (hit.length) reasons.push({ id: rule.id, why: rule.why, files: hit });
	}
	const majors = changesets
		.filter((c) => changesetIsMajor(c.text))
		.map((c) => c.path);
	if (majors.length) reasons.push({ ...MAJOR_RELEASE, files: majors });
	return { door: reasons.length ? "one-way" : "two-way", reasons };
}

/** Reasons the developer has not overridden (`overridden`: rule ids). */
export function openReasons(result, overridden = []) {
	return result.reasons.filter((r) => !overridden.includes(r.id));
}

// ---------------------------------------------------------------------------------------------
// I/O

const run = (cmd, args, cwd) =>
	execFileSync(cmd, args, {
		cwd,
		encoding: "utf8",
		stdio: ["ignore", "pipe", "pipe"],
		maxBuffer: 64 * 1024 * 1024,
	});
const tryRun = (cmd, args, cwd) => {
	try {
		return run(cmd, args, cwd);
	} catch {
		return null;
	}
};
const lines = (s) => (s ?? "").split("\n").filter(Boolean);

/**
 * The paths in a PR's file list (the pages of `gh api pulls/<n>/files`): each file, and the old path
 * of a renamed one. Throws when the list has fewer files than the PR changes (GitHub lists at most
 * 3000), so that a short list never classifies a PR as two-way.
 */
export function prFilePaths(pages, changedFiles) {
	const entries = pages.flat();
	if (!Number.isInteger(changedFiles) || entries.length < changedFiles)
		throw new Error(
			`GitHub listed ${entries.length} of the PR's ${changedFiles ?? "?"} changed files, so it cannot be classified`,
		);
	return [
		...new Set(
			entries.flatMap((f) => [f.filename, f.previous_filename].filter(Boolean)),
		),
	];
}

/**
 * The changed files and changeset texts of PR `pr` (GitHub), or of this branch vs origin/main. Any
 * error reading the PR's files throws: the ready gate fails closed on it.
 */
export function prInputs(pr, cwd = process.cwd()) {
	let files;
	let rev;
	if (pr) {
		const info = JSON.parse(
			run(
				"gh",
				[
					"pr",
					"view",
					String(pr),
					"--json",
					"headRefOid,headRefName,changedFiles",
				],
				cwd,
			),
		);
		// Not `gh pr diff --name-only`: GitHub refuses the diff of a large PR (HTTP 406).
		files = prFilePaths(
			JSON.parse(
				run(
					"gh",
					[
						"api",
						"--paginate",
						"--slurp",
						`repos/{owner}/{repo}/pulls/${pr}/files?per_page=100`,
					],
					cwd,
				),
			),
			info.changedFiles,
		);
		tryRun("git", ["fetch", "-q", "origin", info.headRefName], cwd);
		rev = info.headRefOid;
	} else {
		const base = run("git", ["merge-base", "origin/main", "HEAD"], cwd).trim();
		files = lines(
			run("git", ["diff", "--no-renames", "--name-only", base, "HEAD"], cwd),
		);
		rev = "HEAD";
	}
	const changesets = files
		.filter(
			(f) => /^\.changeset\/[^/]+\.md$/.test(f) && !f.endsWith("README.md"),
		)
		.map((path) => ({
			path,
			text: tryRun("git", ["show", `${rev}:${path}`], cwd) ?? "",
		}));
	return { files, changesets };
}

export function classifyPr(pr, cwd) {
	return classifyDoor(prInputs(pr, cwd));
}

function describe(result) {
	if (result.door === "two-way")
		return "two-way door: every change can be reverted";
	return `one-way door:\n${result.reasons
		.map(
			(r) =>
				`- ${r.id}: ${r.why} (${r.files.slice(0, 5).join(", ")}${r.files.length > 5 ? ", …" : ""})`,
		)
		.join("\n")}`;
}

function main([command, prArg, ...rest]) {
	const pr = prArg && /^\d+$/.test(prArg) ? Number(prArg) : null;
	if (command === "classify") {
		const result = classifyPr(pr, process.cwd());
		console.log(
			rest.includes("--json") || prArg === "--json"
				? JSON.stringify(result)
				: describe(result),
		);
		return 0;
	}
	if (command === "label" && pr) {
		const result = classifyPr(pr, process.cwd());
		const add = LABELS[result.door];
		const remove = LABELS[result.door === "one-way" ? "two-way" : "one-way"];
		run(
			"gh",
			["pr", "edit", String(pr), "--add-label", add, "--remove-label", remove],
			process.cwd(),
		);
		console.log(`#${pr}: ${describe(result)}`);
		return 0;
	}
	console.error("usage: pr-door.mjs classify [<PR>] [--json] | label <PR>");
	return 2;
}

if (
	process.argv[1] &&
	resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
	try {
		process.exitCode = main(process.argv.slice(2));
	} catch (err) {
		console.error(`pr-door: ${err.message}`);
		process.exitCode = 2;
	}
}
