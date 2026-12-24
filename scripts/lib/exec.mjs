// The `git` and `gh` calls the PR pipeline's scripts share: scripts/pr-ledger.mjs (the review
// ledger) and .claude/hooks/pr-pipeline.mjs (the hooks). No dependencies: the hooks load this file.

import { execFileSync } from "node:child_process";

// ---------------------------------------------------------------------------------------------
// git

/** `git <args>` in `cwd`: stdout as text. Throws when git fails. */
export const git = (cwd, ...args) =>
	execFileSync("git", args, {
		cwd,
		encoding: "utf8",
		stdio: ["ignore", "pipe", "pipe"],
		maxBuffer: 256 * 1024 * 1024,
	});

/** Like `git`, but null when git fails. */
export const tryGit = (cwd, ...args) => {
	try {
		return git(cwd, ...args);
	} catch {
		return null;
	}
};

// ---------------------------------------------------------------------------------------------
// GitHub

/** `gh <args>`: stdout as text. Throws when gh fails. */
export const gh = (...args) =>
	execFileSync("gh", args, {
		encoding: "utf8",
		stdio: ["pipe", "pipe", "pipe"],
		maxBuffer: 64 * 1024 * 1024,
	});

/** `gh <args>` with `input` on stdin: the JSON it prints, or null when it prints nothing. Throws when gh fails. */
export function ghJson(args, input) {
	const out = execFileSync("gh", args, {
		encoding: "utf8",
		input,
		stdio: ["pipe", "pipe", "pipe"],
		maxBuffer: 64 * 1024 * 1024,
	});
	return out.trim() ? JSON.parse(out) : null;
}

/** The `gh` arguments that list a PR's checks with the fields `ciState` (pr-ledger.mjs) reads. */
export const prChecksArgs = (pr) => [
	"pr",
	"checks",
	String(pr),
	"--json",
	"name,bucket,link,workflow",
];

/**
 * A PR's checks, read by `run`, which calls `gh` with `prChecksArgs` and returns the parsed JSON.
 * The ledger and the hooks each bring their own `run` (they differ in working directory, timeout
 * and what an empty answer means), and share here how a failed `gh pr checks` is read: [] when
 * GitHub reports no checks, the checks themselves when some fail or are pending, else the error.
 */
export function readPrChecks(run) {
	try {
		return run();
	} catch (err) {
		// `gh pr checks` exits non-zero for failing or pending checks, with the JSON on stdout.
		if (err.stdout?.trim()) return JSON.parse(err.stdout);
		if (/no checks reported/.test(`${err.stderr ?? ""}${err.stdout ?? ""}`))
			return [];
		throw err;
	}
}
