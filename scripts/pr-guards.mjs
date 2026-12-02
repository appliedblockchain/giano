#!/usr/bin/env node
// Guards on pipeline agents' commits (openspec: pr-pipeline-guardrails, design D6 and D7).
//
//   node scripts/pr-guards.mjs scope --rev <rev> [--remote-branch <branch>] [--base <branch>]
//   node scripts/pr-guards.mjs test-guard --rev <rev> [--remote-branch <branch>]
//
// Both look at the commits being pushed: `origin/<branch>..<rev>`. `scope` lists files those commits
// change that the PR had not changed (origin/<base>...origin/<branch>), apart from tests next to the
// PR's files, changesets and OpenSpec files. `test-guard` lists ways those commits weaken tests or
// checks: deleted test files, fewer test cases, skips, suppressions, accepted findings, coverage
// thresholds, workflow changes. Exit 0 clean, 1 with findings (printed), 2 on usage errors.
// The pre-push hook runs both for subagents' pushes; developers' own pushes are not checked.
// No dependencies.

import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

// ---------------------------------------------------------------------------------------------
// Scope (D6)

export const TEST_FILE =
	/(\.(test|spec)\.[cm]?[jt]sx?$)|(\.t\.sol$)|(^|\/)(test|tests|__tests__|e2e)\//;

/** The package a path belongs to: its first two segments (`services/wallet-api`), or the root. */
export function packageOf(path) {
	const parts = path.split("/");
	return ["packages", "services", "apps", "e2e"].includes(parts[0]) &&
		parts.length > 2
		? `${parts[0]}/${parts[1]}`
		: ".";
}

/** OpenSpec change folders a list of paths touches (not archived ones). */
function openspecChanges(paths) {
	const names = new Set();
	for (const p of paths) {
		const m = p.match(/^openspec\/changes\/([^/]+)\//);
		if (m && m[1] !== "archive") names.add(m[1]);
	}
	return names;
}

/**
 * Files the agent's commits change outside the PR's scope. In scope: the PR's own files, test
 * files in a package the PR changes, `.changeset/*`, the PR's OpenSpec change folders, and
 * `openspec/specs/` or `openspec/changes/archive/` when the PR has an OpenSpec change (the archive).
 */
export function scopeViolations({ prFiles, agentFiles }) {
	const pr = new Set(prFiles);
	const packages = new Set(prFiles.map(packageOf));
	const changes = openspecChanges(prFiles);
	return [...new Set(agentFiles)].filter((f) => {
		if (pr.has(f)) return false;
		if (f.startsWith(".changeset/")) return false;
		if (TEST_FILE.test(f) && packages.has(packageOf(f))) return false;
		const m = f.match(/^openspec\/changes\/([^/]+)\//);
		if (m && changes.has(m[1])) return false;
		if (
			changes.size &&
			(f.startsWith("openspec/specs/") ||
				f.startsWith("openspec/changes/archive/"))
		)
			return false;
		return true;
	});
}

// ---------------------------------------------------------------------------------------------
// Test integrity (D7)

/** Added-line patterns that skip, narrow or silence a test or a check. */
export const WEAKENING = [
	[
		/\.(skip|only|todo|skipIf|runIf)\s*\(/,
		"skips or narrows tests (skip, only, todo, skipIf, runIf)",
	],
	[
		/\b(skip|todo|only)\s*:\s*(true|['"`])/,
		"skips or narrows tests (a skip/todo/only option)",
	],
	[/\b(xit|xdescribe|xtest)\s*\(/, "skips tests (xit/xdescribe)"],
	[/\btest\.fails\s*\(/, "marks a test as expected to fail"],
	[/\bvm\.skip\s*\(/, "skips a Foundry test (vm.skip)"],
	[/@ts-(ignore|expect-error|nocheck)\b/, "suppresses a type error"],
	[/biome-ignore/, "suppresses a Biome rule"],
	[/eslint-disable/, "suppresses a lint rule"],
	[
		/slither-disable|aderyn-ignore|nosemgrep|gitleaks:allow/,
		"suppresses a security finding",
	],
	[/(istanbul|c8|v8) ignore/, "excludes code from coverage"],
	[/continue-on-error\s*:\s*true/, "lets a CI step fail silently"],
	[/\|\|\s*true\b/, "ignores a command's failure"],
];

/** Files whose change is always a decision. */
export const GUARDED_FILES = [
	[
		/^security\/accepted-findings\.json$/,
		"changes the accepted-findings register",
	],
	[/^scripts\/check-coverage\.mjs$/, "changes coverage thresholds"],
	[
		/(^|\/)(vitest|vite|jest|playwright)\.config\.[cm]?[jt]s$/,
		"changes a test runner config (thresholds, include/exclude, testIgnore, retries)",
	],
	[/(^|\/)foundry\.toml$/, "changes the Foundry config"],
	[/^\.github\/workflows\//, "changes a CI workflow"],
	[/(^|\/)biome\.jsonc?$/, "changes the lint config"],
	[
		/(^|\/)(\.gitleaks\.toml|slither\.config\.json)$/,
		"changes a security scanner's config",
	],
];

/** Test cases declared in a file's text: it()/test() (incl. .each) and Foundry `function test…`. */
export function countTests(text) {
	return (
		(text.match(/\b(it|test)(\.each\s*\([^)]*\))?\s*\(\s*['"`]/g) ?? [])
			.length + (text.match(/\bfunction\s+test\w*\s*\(/g) ?? []).length
	);
}

/**
 * Findings for a set of file changes. Each change is
 * `{ path, status: "A"|"M"|"D", before, after, added: string[] }` (`added`: the added lines).
 */
export function testGuardFindings(changes) {
	const findings = [];
	for (const c of changes) {
		for (const [re, why] of GUARDED_FILES)
			if (re.test(c.path)) findings.push(`${c.path}: ${why}`);
		const isTest = TEST_FILE.test(c.path);
		if (c.status === "D" && isTest) {
			findings.push(`${c.path}: deletes a test file`);
			continue;
		}
		if (isTest && c.status === "M") {
			const was = countTests(c.before ?? "");
			const now = countTests(c.after ?? "");
			if (now < was)
				findings.push(
					`${c.path}: removes ${was - now} test case(s) (${was} → ${now})`,
				);
		}
		for (const line of c.added ?? [])
			for (const [re, why] of WEAKENING)
				if (re.test(line)) {
					findings.push(`${c.path}: ${why}: ${line.trim().slice(0, 120)}`);
					break;
				}
	}
	return findings;
}

// ---------------------------------------------------------------------------------------------
// Git

const git = (cwd, ...args) =>
	execFileSync("git", args, {
		cwd,
		encoding: "utf8",
		stdio: ["ignore", "pipe", "pipe"],
		maxBuffer: 256 * 1024 * 1024,
	});
const tryGit = (cwd, ...args) => {
	try {
		return git(cwd, ...args);
	} catch {
		return null;
	}
};
const lines = (s) => (s ?? "").split("\n").filter(Boolean);

/** The remote branch a rev is pushed to, and its range; null when origin has no such branch. */
export function pushRange(cwd, rev, branch) {
	const remote = `refs/remotes/origin/${branch}`;
	if (tryGit(cwd, "rev-parse", "-q", "--verify", remote) === null) return null;
	return { from: `origin/${branch}`, to: rev };
}

/**
 * Files the PR changes on GitHub (before this push): origin/<base>...origin/<branch>. Throws when
 * that diff fails (origin/<base> never fetched): an empty list would put every file out of scope.
 */
export function prFilesAt(cwd, branch, base) {
	const out = tryGit(
		cwd,
		"diff",
		"--no-renames",
		"--name-only",
		`origin/${base}...origin/${branch}`,
	);
	if (out === null)
		throw new Error(
			`cannot list the PR's files: \`git diff origin/${base}...origin/${branch}\` failed; run \`git fetch origin ${base} ${branch}\``,
		);
	return lines(out);
}

/** File changes in from..to with their contents before and after, and added lines. */
export function changesIn(cwd, from, to) {
	const out = [];
	for (const row of lines(
		git(cwd, "diff", "--no-renames", "--name-status", from, to),
	)) {
		const [status, path] = row.split("\t");
		const s = status[0];
		const before =
			s === "A" ? "" : (tryGit(cwd, "show", `${from}:${path}`) ?? "");
		const after = s === "D" ? "" : (tryGit(cwd, "show", `${to}:${path}`) ?? "");
		const added = lines(
			git(cwd, "diff", "--no-renames", "-U0", from, to, "--", path),
		)
			.filter((l) => l.startsWith("+") && !l.startsWith("+++"))
			.map((l) => l.slice(1));
		out.push({ path, status: s, before, after, added });
	}
	return out;
}

/** Run both guards for a push of `rev` to `branch`. Returns `{ scope: [...], tests: [...] }`. */
export function guardPush(cwd, { rev, branch, base = "main" }) {
	const range = pushRange(cwd, rev, branch);
	if (!range) return { scope: [], tests: [] }; // a new branch: nothing to compare with
	const agentFiles = lines(
		git(cwd, "diff", "--no-renames", "--name-only", range.from, range.to),
	);
	return {
		scope: scopeViolations({
			prFiles: prFilesAt(cwd, branch, base),
			agentFiles,
		}),
		tests: testGuardFindings(changesIn(cwd, range.from, range.to)),
	};
}

// ---------------------------------------------------------------------------------------------
// CLI

function main(argv) {
	const { values, positionals } = parseArgs({
		args: argv,
		allowPositionals: true,
		options: {
			rev: { type: "string", default: "HEAD" },
			"remote-branch": { type: "string" },
			base: { type: "string", default: "main" },
		},
	});
	const [command] = positionals;
	if (!["scope", "test-guard"].includes(command)) {
		console.error(
			"usage: pr-guards.mjs scope|test-guard --rev <rev> [--remote-branch <branch>] [--base <branch>]",
		);
		return 2;
	}
	const cwd = process.cwd();
	const branch =
		values["remote-branch"] ??
		tryGit(cwd, "symbolic-ref", "--short", "-q", "HEAD")?.trim();
	if (!branch) {
		console.error("pr-guards: detached HEAD; pass --remote-branch <branch>");
		return 2;
	}
	tryGit(cwd, "fetch", "-q", "origin", branch, values.base);
	const r = guardPush(cwd, { rev: values.rev, branch, base: values.base });
	const found = command === "scope" ? r.scope : r.tests;
	if (!found.length) {
		console.log(`${command}: clean`);
		return 0;
	}
	console.log(
		command === "scope"
			? `Files outside the PR's scope:\n- ${found.join("\n- ")}`
			: `Changes that weaken tests or checks:\n- ${found.join("\n- ")}`,
	);
	return 1;
}

if (
	process.argv[1] &&
	resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
	try {
		process.exitCode = main(process.argv.slice(2));
	} catch (err) {
		console.error(`pr-guards: ${err.message}`);
		process.exitCode = 2;
	}
}
