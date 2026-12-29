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
 * How a failed `gh pr checks` is read: [] when GitHub reports no checks, the checks themselves
 * when some fail or are pending, else the error. `prChecks` is the one caller.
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

/**
 * A PR's checks (`gh pr checks`), as `ciState` (pr-ledger.mjs) reads them: [] when GitHub reports
 * none, and the checks themselves when some fail or are pending. Throws when `gh` fails otherwise.
 *
 * The ledger and the hooks differ in three things, which are the options:
 *
 * @param {number | string} pr
 * @param {object} [options]
 * @param {string} [options.cwd] where `gh` runs; default: the process's directory
 * @param {number} [options.timeout] milliseconds before `gh` is killed; default: none
 * @param {"null" | "throw"} [options.emptyAnswer] what an exit 0 with nothing on stdout means:
 *   `"null"` (default, the ledger: no answer, and the caller decides) or `"throw"` (the hooks: a
 *   SyntaxError, because the `gh pr ready` gate must fail closed on an answer it cannot read)
 * @param {typeof execFileSync} [options.exec] for tests
 */
export function prChecks(
	pr,
	{ cwd, timeout, emptyAnswer = "null", exec = execFileSync } = {},
) {
	return readPrChecks(() => {
		const out = exec("gh", prChecksArgs(pr), {
			cwd,
			encoding: "utf8",
			stdio: ["ignore", "pipe", "pipe"],
			maxBuffer: 64 * 1024 * 1024,
			timeout,
		});
		if (emptyAnswer === "null" && !out.trim()) return null;
		return JSON.parse(out);
	});
}
