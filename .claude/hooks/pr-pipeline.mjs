#!/usr/bin/env node
// PR pipeline hooks (openspec: pr-automation, design D1, D3, D7, D9, D11).
//
// Claude Code runs this script from .claude/settings.json:
//   post-bash  PostToolUse, sync         `gh pr create` without --draft: tell the model to open a draft;
//                                        a push: post the local-ci/<tier> commit status from the stamp
//   wait       PostToolUse, asyncRewake  `git push` / `arm ci`: wait for CI on the pushed commit
//                                        `gh pr edit --add-reviewer @copilot` / `arm copilot`: wait for Copilot
//                                        exit 0 = nothing to do (silent), exit 2 = wake the session (stderr)
//   post-bash-failure  PostToolUseFailure, sync  a failed Bash call whose push landed, or that
//                                        requested Copilot: ask the model to run the `arm` line
//   pre-bash   PreToolUse, sync          `git push`: deny without a local quick-tier pass (ci-local verify),
//                                        for a subagent also on scope or test-integrity findings (pr-guards),
//                                        and when the remote branch has commits we lack
//                                        `gh pr ready`: deny until both reviews cover the head (ledger);
//                                        this gate fails closed, everything else fails open
// Agents and the pipeline skill call it directly:
//   arm <ci|copilot> <PR>                a no-op the `wait` hook recognises; how a subagent's push or
//                                        Copilot request gets a wait in the main session (D1)
//   lock <PR> <stage> | unlock <PR> <stage>
//   declined <PR>                        the developer said the PR is not done: stop suggesting finalize
//   finalizing <PR> on|off               while on, green CI also wakes the session (to mark ready)
//   publish-local-ci [rev]               post local-ci/<tier> for a pushed commit whose tree has a stamp
//
// Hook input from a subagent (it carries agent_id) is ignored: its output would go to the subagent.
// GIANO_PR_PIPELINE=off or the PR label ai-pipeline:off turns everything off. No dependencies.

import { execFileSync, spawnSync } from "node:child_process";
import {
	existsSync,
	linkSync,
	mkdirSync,
	readFileSync,
	renameSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { basename, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { guardPush } from "../../scripts/pr-guards.mjs";
import { readLedger } from "../../scripts/pr-ledger.mjs";

export const OPT_OUT_LABEL = "ai-pipeline:off";
export const COPILOT_BOT = "copilot-pull-request-reviewer[bot]";
export const POLL_MS = 30_000;
export const CI_DEADLINE_MS = 110 * 60_000;
export const COPILOT_DEADLINE_MS = 60 * 60_000;
export const NO_CHECKS_GRACE_MS = 10 * 60_000;
export const LOCK_TTL_MS = 90 * 60_000;
export const MAX_GH_ERRORS = 10;

// ---------------------------------------------------------------------------------------------
// Shell command parsing

/**
 * Split a shell command into words and control operators, honouring quotes and escapes.
 * Redirections (`2>&1`, `> log`, `&>> log`, `< in`) are dropped together with their target, so they
 * never look like arguments, and the bodies of here-documents (`<<EOF` … `EOF`) are skipped.
 */
export function tokenize(command) {
	const tokens = [];
	let word = null;
	let quote = null;
	let dropNext = false; // the next word is the target of a redirection
	let heredocNext = null; // ...and that redirection is a here-document: `{ strip }`
	let heredocs = []; // here-documents whose bodies start after the next newline
	const push = () => {
		if (word !== null) {
			if (dropNext) {
				if (heredocNext) heredocs.push({ delim: word, ...heredocNext });
				dropNext = false;
				heredocNext = null;
			} else tokens.push({ word });
		}
		word = null;
	};
	// Skip the bodies of pending here-documents, from index k; return the index after them.
	const skipHeredocs = (k) => {
		for (const h of heredocs)
			while (k < command.length) {
				let end = command.indexOf("\n", k);
				if (end < 0) end = command.length;
				const line = command.slice(k, end);
				k = end + 1;
				if ((h.strip ? line.replace(/^\t+/, "") : line) === h.delim) break;
			}
		heredocs = [];
		return k;
	};
	// At a `<` or `>` (or the `&` of `&>`), consume the redirection operator; return the new index.
	const redirection = (i) => {
		if (word !== null && /^\d+$/.test(word)) word = null; // the fd of `2>`
		push();
		let j = i;
		if (command[j] === "&") j++;
		const dir = command[j];
		j++;
		if (dir === ">" && ">|".includes(command[j] ?? " ")) j++;
		else if (dir === "<" && command[j] === "<") {
			j++;
			if (command[j] === "<") j++;
			else {
				heredocNext = { strip: command[j] === "-" };
				if (heredocNext.strip) j++;
			}
		} else if (dir === "<" && command[j] === ">") j++;
		if (command[j] === "&") {
			const dup = command.slice(j + 1).match(/^(\d+|-)(?=$|[\s;&|()<>])/);
			if (dup) return j + dup[0].length; // `>&1`, `<&-`: no target word
			j++;
		}
		dropNext = true;
		return j - 1;
	};
	for (let i = 0; i < command.length; i++) {
		const ch = command[i];
		if (quote) {
			if (ch === quote) quote = null;
			else if (ch === "\\" && quote === '"' && command[i + 1] === "\n") i++;
			else if (ch === "\\" && quote === '"' && i + 1 < command.length)
				word += command[++i];
			else word += ch;
			continue;
		}
		if (ch === "'" || ch === '"') {
			quote = ch;
			word ??= "";
		} else if (ch === "\\" && command[i + 1] === "\n") {
			i++; // a line continuation joins the lines
		} else if (ch === "\\" && i + 1 < command.length) {
			word = (word ?? "") + command[++i];
		} else if (/\s/.test(ch) && ch !== "\n") {
			push();
		} else if (ch === "#" && word === null) {
			while (i + 1 < command.length && command[i + 1] !== "\n") i++;
		} else if (
			ch === "<" ||
			ch === ">" ||
			(ch === "&" && command[i + 1] === ">")
		) {
			i = redirection(i);
		} else if ("\n;&|()".includes(ch)) {
			push();
			dropNext = false;
			heredocNext = null;
			const two = command.slice(i, i + 2);
			if (two === "&&" || two === "||") i++;
			tokens.push({
				op: ch === "\n" ? ";" : two === "&&" || two === "||" ? two : ch,
			});
			// A here-document's body is data, not commands.
			if (ch === "\n" && heredocs.length) i = skipHeredocs(i + 1) - 1;
		} else {
			word = (word ?? "") + ch;
		}
	}
	push();
	return tokens;
}

/** The simple commands of a shell line, each as an argv array, with leading VAR=value removed. */
export function simpleCommands(command) {
	const out = [];
	let current = [];
	for (const t of tokenize(command)) {
		if (t.op) {
			if (current.length) out.push(current);
			current = [];
		} else current.push(t.word);
	}
	if (current.length) out.push(current);
	return out.map((argv) => {
		let i = 0;
		while (i < argv.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(argv[i])) i++;
		return argv.slice(i);
	});
}

/**
 * Variables a command line sets for its own commands (`VAR=x cmd`, `env VAR=x cmd`). They never reach
 * the hook's environment, so the escapes (`GIANO_LOCAL_CI=skip`, the approvals) are read from here.
 */
export function commandEnv(command) {
	const env = {};
	let start = true;
	let afterEnv = false;
	for (const t of tokenize(command)) {
		if (t.op) {
			start = true;
			afterEnv = false;
			continue;
		}
		const m = t.word.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s);
		if (m && (start || afterEnv)) env[m[1]] = m[2];
		else if (start && basename(t.word) === "env") afterEnv = true;
		else {
			start = false;
			afterEnv = false;
		}
	}
	return env;
}

/** Whether an escape variable is set, on the command line or in the session's environment. */
const escaped = (env, name, value) =>
	env[name] === value || process.env[name] === value;

const GIT_GLOBAL_WITH_VALUE = new Set([
	"-C",
	"-c",
	"--git-dir",
	"--work-tree",
	"--namespace",
]);

/** For `git [globals] <sub> ...`: `{ sub, cwd, args }`, or null. */
function gitCommand(argv) {
	if (argv[0] !== "git") return null;
	let i = 1;
	let cwd = null;
	while (i < argv.length && argv[i].startsWith("-")) {
		if (argv[i] === "-C") cwd = argv[i + 1];
		i += GIT_GLOBAL_WITH_VALUE.has(argv[i]) ? 2 : 1;
	}
	return i < argv.length
		? { sub: argv[i], cwd, args: argv.slice(i + 1) }
		: null;
}

/** For `git [globals] push ...`: `{ cwd, args }`, or null. */
function gitPush(argv) {
	const g = gitCommand(argv);
	return g?.sub === "push" ? { cwd: g.cwd, args: g.args } : null;
}

/** git commands that make a commit or move HEAD or a branch. */
const HEAD_MOVERS = new Set([
	"commit",
	"merge",
	"rebase",
	"reset",
	"cherry-pick",
	"revert",
	"am",
	"pull",
	"checkout",
	"switch",
	"update-ref",
	"branch",
]);

/**
 * The git commands in a command line that make a commit or move HEAD or a branch (`git commit`,
 * `git rebase`, ...), also inside `bash -c`. The pre-bash checks run before the command, so they
 * cannot see a commit that the same command makes before it pushes.
 */
export function headMovers(command) {
	const found = [];
	for (const raw of simpleCommands(command)) {
		const argv = unwrap(raw);
		if (SHELLS.has(argv[0])) {
			const c = argv.findIndex((a, i) => i > 0 && /^-[a-z]*c[a-z]*$/.test(a));
			if (c > 0 && argv[c + 1] !== undefined)
				found.push(...headMovers(argv[c + 1]));
			continue;
		}
		const g = gitCommand(argv);
		if (g && HEAD_MOVERS.has(g.sub)) found.push(`git ${g.sub}`);
	}
	return found;
}

/** The PR selector of a `gh pr <sub>` command: a number (also from a PR URL), a branch, or null. */
function prArg(args) {
	for (let i = 0; i < args.length; i++) {
		const a = args[i];
		if (a.startsWith("-")) {
			if (
				!a.includes("=") &&
				i + 1 < args.length &&
				!args[i + 1].startsWith("-") &&
				VALUE_FLAGS.has(a)
			)
				i++;
			continue;
		}
		const m = a.match(
			/^(?:https:\/\/github\.com\/[^/]+\/[^/]+\/pull\/)?(\d+)$/,
		);
		return m ? Number(m[1]) : a; // otherwise a branch name (or URL) that `gh pr view` resolves
	}
	return null;
}
const VALUE_FLAGS = new Set([
	"--add-reviewer",
	"--add-label",
	"--remove-label",
	"--title",
	"-t",
	"--body",
	"-b",
	"--base",
	"-B",
	"--repo",
	"-R",
	"--add-assignee",
	"--milestone",
	"--body-file",
	"-F",
	"--head",
	"-H",
	"--label",
	"-l",
	"--reviewer",
	"-r",
	"--assignee",
	"-a",
]);

/** The values of a flag that may repeat or use `=`, split on commas. */
function flagValues(args, flag) {
	const values = [];
	for (let i = 0; i < args.length; i++) {
		if (args[i] === flag && i + 1 < args.length) values.push(args[++i]);
		else if (args[i].startsWith(`${flag}=`))
			values.push(args[i].slice(flag.length + 1));
	}
	return values.flatMap((v) => v.split(",")).map((v) => v.trim());
}

/** `dir` joined to the directory `base` (null: the session's cwd), with `~` expanded. */
function chdir(base, dir) {
	const expanded = dir.replace(/^~(?=$|\/)/, homedir());
	return isAbsolute(expanded) ? expanded : join(base ?? ".", expanded);
}

/**
 * Commands that run the command after them: the options that take a value as the next word, whether
 * `NAME=value` words may come before the command (env), and how many positional words precede it
 * (timeout's duration).
 */
const WRAPPERS = {
	command: {},
	builtin: {},
	exec: { values: ["-a"] },
	nohup: {},
	time: { values: ["-f", "-o", "--format", "--output"] },
	sudo: {
		values: [
			"-u",
			"-g",
			"-C",
			"-D",
			"-h",
			"-p",
			"-r",
			"-t",
			"-T",
			"-U",
			"--user",
			"--group",
			"--close-from",
			"--chdir",
			"--host",
			"--prompt",
			"--role",
			"--type",
			"--command-timeout",
			"--other-user",
		],
	},
	env: {
		values: ["-u", "-C", "-S", "--unset", "--chdir", "--split-string"],
		assignments: true,
	},
	timeout: {
		values: ["-s", "-k", "--signal", "--kill-after"],
		positionals: 1,
	},
	nice: { values: ["-n", "--adjustment"] },
	ionice: {
		values: [
			"-c",
			"-n",
			"-p",
			"-P",
			"-u",
			"--class",
			"--classdata",
			"--pid",
			"--pgid",
			"--uid",
		],
	},
	stdbuf: { values: ["-i", "-o", "-e", "--input", "--output", "--error"] },
	caffeinate: { values: ["-t", "-w"] },
	xargs: {
		values: [
			"-a",
			"-d",
			"-E",
			"-I",
			"-L",
			"-n",
			"-P",
			"-s",
			"--arg-file",
			"--delimiter",
			"--max-args",
			"--max-chars",
			"--max-procs",
			"--process-slot-var",
		],
	},
};
const SHELLS = new Set(["bash", "sh", "zsh", "dash"]);
/** Shell words that may stand before a command: `if gh pr ready 7; then …`, `while …; do git push`. */
const KEYWORDS = new Set([
	"if",
	"then",
	"elif",
	"else",
	"do",
	"while",
	"until",
	"!",
	"{",
]);

/**
 * The command a simple command runs, without wrappers (`env -u X A=1`, `timeout 60`, `nice -n 5`,
 * `command`, `time`, `nohup`, ...) and shell keywords (`if`, `then`, `do`, `!`, ...), with `gh` and
 * `git` named by their basename (`/opt/homebrew/bin/gh`).
 */
export function unwrap(argv) {
	let a = argv;
	for (;;) {
		const name = basename(a[0] ?? "");
		let i = 1;
		const w = Object.hasOwn(WRAPPERS, name) ? WRAPPERS[name] : null;
		if (w) {
			while (i < a.length) {
				const word = a[i];
				if (word === "--") {
					i++;
					break;
				}
				if (word.startsWith("-")) i += w.values?.includes(word) ? 2 : 1;
				else if (w.assignments && /^[A-Za-z_][A-Za-z0-9_]*=/.test(word)) i++;
				else break;
			}
			i += w.positionals ?? 0;
		} else if (!KEYWORDS.has(a[0])) break;
		a = a.slice(i);
	}
	const name = basename(a[0] ?? "");
	return ["gh", "git", ...SHELLS].includes(name) ? [name, ...a.slice(1)] : a;
}

/**
 * Classify a Bash command line into the pipeline events it contains, in order.
 * Each is `{ kind, ... }` with kind push | ready | create | copilot | arm. A `cd <dir>` earlier in
 * the line moves the directory of later commands: push events carry it in `cwd` (null: the
 * session's cwd), ready and copilot events only when it is set.
 */
export function classify(command, startDir = null) {
	const events = [];
	let dir = startDir;
	for (const raw of simpleCommands(command)) {
		const argv = unwrap(raw);
		if (SHELLS.has(argv[0])) {
			// `bash -c "<command>"` runs a command line of its own, in a subshell.
			const c = argv.findIndex((a, i) => i > 0 && /^-[a-z]*c[a-z]*$/.test(a));
			if (c > 0 && argv[c + 1] !== undefined)
				events.push(...classify(argv[c + 1], dir));
			continue;
		}
		if (argv[0] === "cd") {
			const target = argv.find((a, i) => i > 0 && !a.startsWith("-"));
			if (target !== undefined) dir = chdir(dir, target);
			else if (argv.length === 1) dir = homedir();
			continue;
		}
		const at = dir ? { cwd: dir } : {};
		const push = gitPush(argv);
		if (push) {
			events.push({
				kind: "push",
				...push,
				cwd: push.cwd ? chdir(dir, push.cwd) : dir,
			});
			continue;
		}
		if (argv[0] === "gh" && argv[1] === "pr") {
			const args = argv.slice(3);
			if (argv[2] === "ready")
				events.push({
					kind: "ready",
					pr: prArg(args),
					undo: args.includes("--undo"),
					...at,
				});
			else if (argv[2] === "create")
				events.push({
					kind: "create",
					draft: args.includes("--draft") || args.includes("-d"),
				});
			else if (
				argv[2] === "edit" &&
				flagValues(args, "--add-reviewer").some((r) => /^@?copilot$/i.test(r))
			)
				events.push({ kind: "copilot", pr: prArg(args), ...at });
			continue;
		}
		const script = argv.findIndex((w) => /(^|\/)pr-pipeline\.mjs$/.test(w));
		if (
			script >= 0 &&
			argv[script + 1] === "arm" &&
			["ci", "copilot"].includes(argv[script + 2])
		) {
			const pr = Number(argv[script + 3]);
			const since = Number(argv[argv.indexOf("--since", script) + 1]);
			if (Number.isInteger(pr) && pr > 0)
				events.push({
					kind: "arm",
					stage: argv[script + 2],
					pr,
					...(argv.includes("--since") && since > 0 ? { since } : {}),
				});
		}
	}
	return events;
}

/**
 * The branches a `git push` updates: one `{ branch, source }` per refspec, in order (branch null:
 * the current branch). Tags and deletes are not branch updates and are left out; an `--all` or
 * `--mirror` push gives none.
 */
export function pushTargets(args) {
	if (args.some((a) => ["--all", "--mirror", "--delete", "-d"].includes(a)))
		return [];
	const positional = [];
	for (let i = 0; i < args.length; i++) {
		if (args[i].startsWith("-")) {
			if (
				["-o", "--push-option", "--repo", "--receive-pack", "--exec"].includes(
					args[i],
				)
			)
				i++;
			continue;
		}
		positional.push(args[i]);
	}
	const refspecs = positional.slice(1);
	// `git push --tags` with no refspec pushes the tags only.
	if (refspecs.length === 0)
		return args.includes("--tags") ? [] : [{ branch: null, source: "HEAD" }];
	const targets = [];
	for (const refspec of refspecs) {
		const spec = refspec.replace(/^\+/, "");
		if (spec.startsWith(":")) continue;
		const [src, dst = src] = spec.split(":");
		if (dst.startsWith("refs/tags/")) continue;
		const branch = dst.replace(/^refs\/heads\//, "");
		targets.push({ branch: branch === "HEAD" ? null : branch, source: src });
	}
	return targets;
}

// ---------------------------------------------------------------------------------------------
// Decisions over GitHub state (pure)

/**
 * CI state from `gh pr checks --json name,bucket,link,workflow`. Cancelled runs are not failures,
 * and a cancelled duplicate of a job that passed is ignored; any other cancelled check leaves CI
 * without a result, so it is `cancelled`, not green.
 */
export function ciState(checks) {
	if (!checks.length) return { state: "none" };
	if (checks.some((c) => c.bucket === "pending")) return { state: "pending" };
	const failed = checks.filter((c) => c.bucket === "fail");
	if (failed.length) return { state: "fail", failed };
	// A cancelled check is a duplicate run's only when the same job passed (same workflow and
	// name), or when its name is an unexpanded matrix template (a run cancelled before it
	// started) beside a passing check of the same workflow.
	const pass = checks.filter((c) => c.bucket === "pass");
	const duplicate = (c) =>
		pass.some(
			(p) =>
				(p.workflow ?? "") === (c.workflow ?? "") &&
				(p.name === c.name || /\$\{\{/.test(c.name ?? "")),
		);
	const cancelled = checks.filter(
		(c) => c.bucket === "cancel" && !duplicate(c),
	);
	return cancelled.length
		? { state: "cancelled", cancelled }
		: { state: "pass" };
}

/**
 * Copilot's review of the PR submitted at or after `since` (ms), the time of the request, or
 * undefined. A review from before the request is never its answer. No slack for clock skew: a
 * review takes minutes, far more than any skew.
 */
export function copilotReview(reviews, since) {
	return reviews.find(
		(r) => r.user?.login === COPILOT_BOT && Date.parse(r.submitted_at) >= since,
	);
}

/** The time (ms) of the latest Copilot review request in a PR's timeline events, or null. */
export function copilotRequestedAt(events) {
	const times = events
		.filter(
			(e) =>
				e.event === "review_requested" &&
				/copilot/i.test(e.requested_reviewer?.login ?? ""),
		)
		.map((e) => Date.parse(e.created_at));
	return times.length ? Math.max(...times) : null;
}

/** The verdict line of a Copilot review body (`### 🟡 Changes recommended`), if any. */
export function copilotVerdict(body = "") {
	const m = body.match(/^###\s+(.+)$/m);
	return m ? m[1].trim() : "no verdict line";
}

/** Counts of open and done tasks in a tasks.md. */
export function taskCounts(text) {
	return {
		open: (text.match(/^\s*- \[ \]/gm) ?? []).length,
		done: (text.match(/^\s*- \[[xX]\]/gm) ?? []).length,
	};
}

/** The OpenSpec change names a list of changed paths touches (not archived ones). */
export function touchedChanges(paths) {
	const names = new Set();
	for (const p of paths) {
		const m = p.match(/^openspec\/changes\/([^/]+)\//);
		if (m && m[1] !== "archive") names.add(m[1]);
	}
	return [...names];
}

/** Whether green CI should prompt a finalize suggestion (D11). */
export function shouldNudge({ isDraft, entries, changes, suggestedSha, head }) {
	if (!isDraft || suggestedSha === head) return false;
	if (entries.some((e) => e.stage === "internal")) return false;
	if (changes.length === 0) return false;
	return changes.every(
		(c) => c.tasks && c.tasks.open === 0 && c.tasks.done > 0,
	);
}

/** Remote commits whose patches are not in local HEAD, from `git cherry HEAD origin/<branch>`. */
export function foreignCommits(cherryOutput) {
	return cherryOutput
		.split("\n")
		.filter((l) => l.startsWith("+ "))
		.map((l) => l.slice(2).trim());
}

/** Whether a lock file's content is still live. */
export function lockLive(content, now) {
	try {
		const lock = JSON.parse(content);
		return now - Date.parse(lock.at) < LOCK_TTL_MS ? lock : null;
	} catch {
		return null;
	}
}

// ---------------------------------------------------------------------------------------------
// I/O

const run = (cmd, args, cwd, timeout = 120_000) =>
	execFileSync(cmd, args, {
		cwd,
		encoding: "utf8",
		stdio: ["ignore", "pipe", "pipe"],
		maxBuffer: 64 * 1024 * 1024,
		timeout,
	});
const tryRun = (cmd, args, cwd, timeout) => {
	try {
		return run(cmd, args, cwd, timeout);
	} catch (err) {
		return err.stdout ?? null;
	}
};
const ghJson = (args, cwd, timeout) => {
	const out = tryRun("gh", args, cwd, timeout);
	try {
		return out?.trim() ? JSON.parse(out) : null;
	} catch {
		return null;
	}
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * The directory a long wait runs from: the clone's main worktree. A wait can outlive the worktree
 * the push came from (an agent's or a scratch worktree is often removed right after pushing), and
 * every `gh` and `git` call in a removed directory fails with ENOENT. Falls back to `cwd`.
 */
export function waitHome(cwd) {
	const common = tryRun(
		"git",
		["rev-parse", "--path-format=absolute", "--git-common-dir"],
		cwd,
	)?.trim();
	if (!common) return cwd;
	return common.endsWith("/.git") ? common.slice(0, -"/.git".length) : cwd;
}

function stateDir(cwd) {
	const common = run(
		"git",
		["rev-parse", "--path-format=absolute", "--git-common-dir"],
		cwd,
	).trim();
	const dir = join(common, "pr-pipeline");
	mkdirSync(dir, { recursive: true });
	return dir;
}

const PR_FIELDS =
	"number,state,isDraft,headRefOid,headRefName,baseRefName,labels,url";

/** The open PR for a number or branch, or null (none, closed, or `gh` failed). */
function prView(selector, cwd, timeout) {
	const args = ["pr", "view", "--json", PR_FIELDS];
	if (selector) args.splice(2, 0, String(selector));
	const pr = ghJson(args, cwd, timeout);
	return pr && pr.state === "OPEN" ? pr : null;
}

/** Like prView for a known PR number, but throws when `gh` fails instead of returning null. */
function prViewStrict(number, cwd) {
	const pr = JSON.parse(
		run("gh", ["pr", "view", String(number), "--json", PR_FIELDS], cwd),
	);
	return pr.state === "OPEN" ? pr : null;
}

/** The PR's checks; [] when GitHub reports none; throws when `gh` fails. */
function prChecks(number, cwd) {
	const args = ["pr", "checks", String(number)];
	args.push("--json", "name,bucket,link,workflow");
	try {
		return JSON.parse(run("gh", args, cwd));
	} catch (err) {
		// `gh pr checks` exits non-zero for failing or pending checks, with the JSON on stdout.
		if (err.stdout?.trim()) return JSON.parse(err.stdout);
		if (/no checks reported/.test(`${err.stderr ?? ""}${err.stdout ?? ""}`))
			return [];
		throw err;
	}
}

const gitIsAncestor = (cwd) => (older, newer) => {
	try {
		run("git", ["merge-base", "--is-ancestor", older, newer], cwd);
		return true;
	} catch {
		return false;
	}
};

const optedOut = (pr) => pr.labels?.some((l) => l.name === OPT_OUT_LABEL);
const short = (sha) => sha.slice(0, 8);
const currentBranch = (cwd) =>
	tryRun("git", ["symbolic-ref", "--short", "-q", "HEAD"], cwd)?.trim() || null;

function changesWithTasks(pr, cwd) {
	const paths = (
		tryRun("gh", ["pr", "diff", String(pr.number), "--name-only"], cwd) ?? ""
	)
		.split("\n")
		.filter(Boolean);
	return touchedChanges(paths).map((name) => {
		const text = tryRun(
			"git",
			["show", `${pr.headRefOid}:openspec/changes/${name}/tasks.md`],
			cwd,
		);
		return { name, tasks: text ? taskCounts(text) : null };
	});
}

// ---------------------------------------------------------------------------------------------
// Events

/**
 * Wait for CI on `sha` of PR `number`. Returns `{ code, message }`. `view` returns the open PR or
 * null (closed), `checks` the check list; either throws when `gh` fails, and the wait polls again,
 * up to MAX_GH_ERRORS failures in a row.
 */
export async function ciWait({
	number,
	sha,
	cwd,
	now = Date.now,
	poll = sleep,
	view = prViewStrict,
	checks,
	nudge,
	finalizing,
	isAncestor = gitIsAncestor(cwd),
}) {
	const started = now();
	const getChecks = checks ?? (() => prChecks(number, cwd));
	// A finalizing session waits for this wait's verdict, so it is told when there is none.
	const stalled = (why) =>
		finalizing?.(number)
			? {
					code: 2,
					message: `[pr-pipeline] Stopped waiting for CI on PR #${number} at ${short(sha)} while it is being finalized: ${why}. Check \`gh pr checks ${number}\`; when CI is running, re-arm with \`node .claude/hooks/pr-pipeline.mjs arm ci ${number}\`. Do not mark it ready until CI is green.`,
				}
			: { code: 0, message: why };
	let errors = 0;
	while (now() - started < CI_DEADLINE_MS) {
		await poll(POLL_MS);
		let pr;
		let list;
		try {
			pr = view(number, cwd);
			if (pr && !optedOut(pr) && pr.headRefOid === sha) list = getChecks();
			errors = 0;
		} catch (err) {
			if (++errors < MAX_GH_ERRORS) continue;
			return {
				code: 2,
				message: `[pr-pipeline] Stopped waiting for CI on PR #${number} at ${short(sha)}: \`gh\` failed ${errors} times in a row (${String(err.message).split("\n")[0]}). Check \`gh pr checks ${number}\` yourself, and start pr-ci-fixer if it failed.`,
			};
		}
		if (!pr || optedOut(pr))
			return { code: 0, message: "PR closed or opted out" };
		if (pr.headRefOid !== sha) {
			// GitHub may not show the push yet: an older head is lag, anything else is a newer push.
			if (
				isAncestor(pr.headRefOid, sha) &&
				now() - started < NO_CHECKS_GRACE_MS
			)
				continue;
			return { code: 0, message: `superseded by ${short(pr.headRefOid)}` };
		}
		const ci = ciState(list);
		if (ci.state === "pending") continue;
		if (ci.state === "none") {
			if (now() - started < NO_CHECKS_GRACE_MS) continue;
			return stalled("no CI checks were reported");
		}
		if (ci.state === "cancelled") {
			const list = ci.cancelled
				.map(
					(c) =>
						`- ${c.workflow ? `${c.workflow} / ` : ""}${c.name}: ${c.link}`,
				)
				.join("\n");
			// No result is not green: tell a finalizing session, which waits for green CI.
			return finalizing?.(number)
				? {
						code: 2,
						message: `[pr-pipeline] CI was cancelled on PR #${number} at ${short(sha)}, so it is not green:\n${list}\nDo not mark it ready. Re-run the cancelled workflows (\`gh run rerun <run-id>\`), then run \`node .claude/hooks/pr-pipeline.mjs arm ci ${number}\`.`,
					}
				: { code: 0, message: "CI cancelled" };
		}
		if (ci.state === "fail") {
			const list = ci.failed
				.map(
					(c) =>
						`- ${c.workflow ? `${c.workflow} / ` : ""}${c.name}: ${c.link}`,
				)
				.join("\n");
			return {
				code: 2,
				message: `[pr-pipeline] CI failed on PR #${number} at ${short(sha)}:\n${list}\nStart the pr-ci-fixer agent in the background for PR #${number} at ${sha} (see the pr-pipeline skill).`,
			};
		}
		if (finalizing?.(number))
			return {
				code: 2,
				message: `[pr-pipeline] CI is green on PR #${number} at ${short(sha)} while it is being finalized. Continue the finalize procedure (pr-pipeline skill): mark it ready if \`node scripts/pr-ledger.mjs ready ${number}\` passes.`,
			};
		// The finalize suggestion is a nicety: an error in it (a `gh` failure) means no suggestion.
		let n = null;
		try {
			n = nudge ? nudge(pr) : null;
		} catch {}
		if (n) return { code: 2, message: n };
		return { code: 0, message: "CI green" };
	}
	return stalled(`CI did not finish within ${CI_DEADLINE_MS / 60_000} minutes`);
}

/** Wait for Copilot's review of PR `number`, requested at `since`. */
export async function copilotWait({
	number,
	cwd,
	since,
	now = Date.now,
	poll = sleep,
	view = prViewStrict,
	reviews,
}) {
	const getReviews =
		reviews ??
		(() =>
			ghJson(
				[
					"api",
					"--paginate",
					"--slurp",
					`repos/{owner}/{repo}/pulls/${number}/reviews?per_page=100`,
				],
				cwd,
			)?.flat() ?? []);
	// Look before checking the deadline, and look at once: a re-armed wait for an old request
	// may find its review already there.
	for (let first = true; ; first = false) {
		if (!first) {
			if (now() - since >= COPILOT_DEADLINE_MS) break;
			await poll(POLL_MS);
		}
		let pr;
		try {
			pr = view(number, cwd);
		} catch {
			pr = undefined; // a `gh` error: keep waiting
		}
		if (pr === null || (pr && optedOut(pr)))
			return { code: 0, message: "PR closed or opted out" };
		const review = copilotReview(getReviews(), since);
		if (review)
			return {
				code: 2,
				message: `[pr-pipeline] Copilot reviewed PR #${number} at ${short(review.commit_id)} (review ${review.id}): ${copilotVerdict(review.body)}.\nStart the pr-review-fixer agent in the background, stage copilot, for PR #${number}, review ${review.id} (see the pr-pipeline skill).`,
			};
	}
	return {
		code: 2,
		message: `[pr-pipeline] No Copilot review on PR #${number} within ${COPILOT_DEADLINE_MS / 60_000} minutes of the request. Tell the developer; do not re-request automatically.`,
	};
}

function nudgeFor(cwd) {
	return (pr) => {
		const dir = stateDir(cwd);
		const marker = join(dir, `${pr.number}.suggested`);
		const suggestedSha = existsSync(marker)
			? readFileSync(marker, "utf8").trim()
			: null;
		const { ledger } = readLedger(pr.number);
		const changes = changesWithTasks(pr, cwd);
		if (
			!shouldNudge({
				isDraft: pr.isDraft,
				entries: ledger.entries,
				changes,
				suggestedSha,
				head: pr.headRefOid,
			})
		)
			return null;
		writeFileSync(marker, `${pr.headRefOid}\n`);
		return `[pr-pipeline] CI is green on draft PR #${pr.number} at ${short(pr.headRefOid)}, and every task of ${changes.map((c) => c.name).join(", ")} is checked. It looks ready to finalize. Suggest to the developer, in one line, that they run /pr-pipeline finalize. Do not start it yourself.`;
	};
}

/**
 * Run independent waits together. Resolves with the first result that wakes the session (code 2),
 * telling the session how to re-arm the waits still running, since one hook run wakes it once;
 * or with code 0 when every wait ends silently. `jobs`: `{ arm, run }`, `arm` the re-arm command.
 */
export function firstWake(jobs) {
	if (!jobs.length) return Promise.resolve({ code: 0 });
	return new Promise((done) => {
		const running = new Set(jobs);
		for (const job of jobs)
			job.run().then(
				(r) => finish(job, r),
				(err) =>
					finish(job, { code: 0, message: `wait failed: ${err.message}` }),
			);
		function finish(job, r) {
			if (!running.has(job)) return;
			running.delete(job);
			if (r.code === 2) {
				const rest = [...running];
				running.clear();
				done({
					code: 2,
					message: rest.length
						? `${r.message}\nThe same command also started ${rest.length === 1 ? "a wait" : "waits"} that ${rest.length === 1 ? "is" : "are"} still running; re-arm by running: ${rest.map((j) => `\`${j.arm}\``).join(", ")}`
						: r.message,
				});
			} else if (running.size === 0) done({ code: 0, message: r.message });
		}
	});
}

const ARM = "node .claude/hooks/pr-pipeline.mjs arm";

const safeId = (id) => String(id).replace(/[^A-Za-z0-9_-]/g, "_");

/** When pre-bash saw this Bash call start (ms), or null; the marker is removed. */
export function commandStart(input, cwd) {
	if (!input.tool_use_id) return null;
	try {
		const file = join(
			stateDir(cwd),
			`copilot-start-${safeId(input.tool_use_id)}`,
		);
		const at = Number(readFileSync(file, "utf8"));
		rmSync(file, { force: true });
		return at > 0 ? at : null;
	} catch {
		return null;
	}
}

async function onWait(input) {
	const cwd = input.cwd;
	const jobs = [];
	const seen = new Set();
	for (const ev of classify(input.tool_input?.command ?? "")) {
		const where = ev.cwd ? resolve(cwd, ev.cwd) : cwd;
		const home = waitHome(where);
		if (ev.kind === "push" || (ev.kind === "arm" && ev.stage === "ci")) {
			// One wait per PR: every branch a push updates may have one.
			const prs =
				ev.kind === "arm"
					? [prView(ev.pr, where)]
					: pushTargets(ev.args).map((target) => {
							const pr = prView(target.branch ?? currentBranch(where), where);
							if (pr)
								pr.pushed = tryRun(
									"git",
									["rev-parse", "--verify", "-q", `${target.source}^{commit}`],
									where,
								)?.trim();
							return pr;
						});
			for (const pr of prs) {
				if (!pr || optedOut(pr) || seen.has(`ci ${pr.number}`)) continue;
				seen.add(`ci ${pr.number}`);
				jobs.push({
					arm: `${ARM} ci ${pr.number}`,
					run: () =>
						ciWait({
							number: pr.number,
							sha: pr.pushed || pr.headRefOid,
							cwd: home,
							nudge: nudgeFor(home),
							finalizing: (n) =>
								existsSync(join(stateDir(home), `${n}.finalizing`)),
						}),
				});
			}
		} else if (
			ev.kind === "copilot" ||
			(ev.kind === "arm" && ev.stage === "copilot")
		) {
			const pr = prView(ev.pr ?? currentBranch(where), where);
			if (!pr || optedOut(pr) || seen.has(`copilot ${pr.number}`)) continue;
			seen.add(`copilot ${pr.number}`);
			// A request in this command: from when the command started (recorded by pre-bash), so a
			// review that lands before the command ends still counts. `arm copilot` without
			// --since waits for an earlier request: take its time from the PR's timeline.
			const since =
				ev.since ??
				(ev.kind === "copilot" ? commandStart(input, cwd) : null) ??
				(ev.kind === "arm"
					? copilotRequestedAt(
							ghJson(
								[
									"api",
									"--paginate",
									"--slurp",
									`repos/{owner}/{repo}/issues/${pr.number}/timeline?per_page=100`,
								],
								where,
							)?.flat() ?? [],
						)
					: null) ??
				Date.now();
			jobs.push({
				arm: `${ARM} copilot ${pr.number} --since ${since}`,
				run: () => copilotWait({ number: pr.number, cwd: home, since }),
			});
		}
	}
	return firstWake(jobs);
}

function onPostBash(input) {
	const events = classify(input.tool_input?.command ?? "");
	if (events.some((e) => e.kind === "create" && !e.draft))
		return {
			context:
				"[pr-pipeline] This repository opens PRs as drafts, and they stay drafts through the internal and Copilot reviews (AGENTS.md). Convert the PR you just opened with `gh pr ready --undo <PR>`. When the work is done, suggest /pr-pipeline finalize to the developer.",
		};
	return null;
}

/** Time the post-bash-failure hook may use, well below its 30 s timeout in .claude/settings.json. */
export const POST_FAILURE_BUDGET_MS = 20_000;

/**
 * A failed Bash call fires PostToolUseFailure, not PostToolUse, so the `wait` hook never sees it;
 * yet a push or a Copilot request earlier in the command may have gone through (`git push &&
 * false`). Returns context asking the model to run the matching `arm` lines, or null. Quick and
 * synchronous: it never waits itself.
 */
function onPostBashFailure(
	input,
	deadline = Date.now() - process.uptime() * 1000 + POST_FAILURE_BUDGET_MS,
) {
	const cwd = input.cwd;
	const left = () => Math.min(8_000, deadline - Date.now());
	const lines = [];
	for (const ev of classify(input.tool_input?.command ?? "")) {
		if (left() < 1000) break;
		const where = ev.cwd ? resolve(cwd, ev.cwd) : cwd;
		if (ev.kind === "push") {
			for (const target of pushTargets(ev.args)) {
				if (left() < 1000) break;
				const branch = target.branch ?? currentBranch(where);
				if (!branch) continue;
				const pushed = tryRun(
					"git",
					["rev-parse", "--verify", "-q", `${target.source}^{commit}`],
					where,
				)?.trim();
				const remote = tryRun(
					"git",
					["ls-remote", "origin", `refs/heads/${branch}`],
					where,
					left(),
				)
					?.trim()
					.split(/\s/)[0];
				if (!pushed || remote !== pushed || left() < 1000) continue;
				const pr = prView(branch, where, left());
				if (pr && !optedOut(pr))
					lines.push(
						`- the push of ${short(pushed)} to ${branch} landed: run \`${ARM} ci ${pr.number}\``,
					);
			}
		} else if (ev.kind === "copilot") {
			const pr = prView(ev.pr ?? currentBranch(where), where, left());
			if (!pr || optedOut(pr)) continue;
			const since = commandStart(input, cwd);
			lines.push(
				`- if the Copilot request for PR #${pr.number} went through (\`gh pr view ${pr.number} --json reviewRequests\` lists Copilot, or it already reviewed), run \`${ARM} copilot ${pr.number}${since ? ` --since ${since}` : ""}\``,
			);
		}
	}
	return lines.length
		? {
				context: `[pr-pipeline] This Bash call failed, so no wait started, but part of it went through:\n${lines.join("\n")}`,
			}
		: null;
}

/**
 * Time the pre-bash hook may use, from the start of the process: below the hook's 60 s timeout in
 * .claude/settings.json, because Claude Code runs the command anyway when the hook is killed.
 */
export const PRE_BASH_BUDGET_MS =
	Number(process.env.GIANO_PR_PIPELINE_PRE_BASH_MS) || 50_000; // the env knob is for tests
/** Time kept back for the ready gate when the same command also pushes. */
const READY_RESERVE_MS = 30_000;

function onPreBash(
	input,
	deadline = Date.now() - process.uptime() * 1000 + PRE_BASH_BUDGET_MS,
) {
	const cwd = input.cwd;
	const events = classify(input.tool_input?.command ?? "");
	// The gate reads the PR's head on GitHub before the command runs; a push earlier in the same
	// command would change that head after the check, so the two must be separate calls.
	const push = events.findIndex((e) => e.kind === "push");
	if (
		process.env.GIANO_PR_PIPELINE !== "off" &&
		push >= 0 &&
		events.some((e, i) => i > push && e.kind === "ready" && !e.undo)
	)
		return {
			deny: "[pr-pipeline] Run `gh pr ready` as a command of its own, after the push: the ready gate checks the PR's head on GitHub before the command runs, and this push changes it.",
		};
	// The local CI check and an agent's scope and test guards look at the commits as they are before
	// the command runs; a commit the same command makes before it pushes would go unchecked.
	if (input.agent_id && push >= 0) {
		const movers = [...new Set(headMovers(input.tool_input?.command ?? ""))];
		if (movers.length)
			return {
				deny: `[pr-pipeline] Push in a Bash call of its own. This command also runs ${movers.join(", ")}, and the push checks run before the command, so they would not see what it commits. Run that first, then the local CI and the guards, then \`git push\` alone.`,
			};
	}
	// A Copilot request: remember when the command started, so the wait counts reviews from then.
	if (input.tool_use_id && events.some((e) => e.kind === "copilot"))
		try {
			writeFileSync(
				join(stateDir(cwd), `copilot-start-${safeId(input.tool_use_id)}`),
				`${Date.now()}\n`,
			);
		} catch {}
	const reserve = events.some((e) => e.kind === "ready" && !e.undo)
		? READY_RESERVE_MS
		: 0;
	// The timeout for one call of the push guard: what is left, minus the gate's reserve.
	const slice = () => Math.min(15_000, deadline - Date.now() - reserve);
	const env = commandEnv(input.tool_input?.command ?? "");
	for (const ev of events) {
		const where = ev.cwd ? resolve(cwd, ev.cwd) : cwd;
		if (ev.kind === "push") {
			const deny = pushChecks(ev, where, input, env, slice);
			if (deny) return { deny };
		}
		// A lease naming the exact remote commit it replaces is a deliberate, approved rewrite (a
		// rebase the developer agreed to force-push): git itself refuses it if the remote moved.
		if (ev.kind === "push" && !input.agent_id && !explicitLease(ev.args))
			for (const target of pushTargets(ev.args)) {
				const branch = target.branch ?? currentBranch(where);
				if (!branch || slice() < 1000) continue; // out of time: the guard fails open
				// Into a private ref, not origin/<branch>: moving the remote-tracking ref would make a
				// plain `--force-with-lease` in this push expect the new remote head and overwrite it.
				const peek = `refs/pr-pipeline/remote/${branch}`;
				tryRun("git", ["update-ref", "-d", peek], where); // never compare with a stale copy
				tryRun(
					"git",
					[
						"fetch",
						"-q",
						"--no-tags",
						"--refmap=",
						"origin",
						`+refs/heads/${branch}:${peek}`,
					],
					where,
					slice(),
				);
				if (
					slice() < 1000 ||
					tryRun("git", ["rev-parse", "-q", "--verify", peek], where) === null
				)
					continue;
				const foreign = foreignCommits(
					tryRun(
						"git",
						["cherry", target.source, peek],
						where,
						Math.max(1000, slice()),
					) ?? "",
				);
				// The label opt-out lifts the guard too; look it up only when the guard would deny.
				const pr =
					foreign.length && slice() >= 1000
						? prView(branch, where, slice())
						: null;
				if (foreign.length && !(pr && optedOut(pr))) {
					const log = foreign
						.map(
							(c) =>
								`- ${tryRun("git", ["log", "-1", "--format=%h %s (%an)", c], where)?.trim() ?? c}`,
						)
						.join("\n");
					return {
						deny: `[pr-pipeline] origin/${branch} has ${foreign.length} commit(s) that are not in your branch, probably pushed by a pipeline agent:\n${log}\nRun \`git pull --rebase\` and push again. Do not force-push.`,
					};
				}
			}
		if (ev.kind === "ready" && !ev.undo) {
			if (process.env.GIANO_PR_PIPELINE === "off") continue;
			// Unlike the push guard and the waits, the gate fails closed: a check that errors or
			// cannot finish in time denies `gh pr ready` with the reason.
			const deny = readyGate(
				ev.pr ?? currentBranch(where),
				where,
				deadline - Date.now(),
			);
			if (deny) return { deny };
		}
	}
	return null;
}

/**
 * The checks every push gets before it runs (openspec pr-pipeline-guardrails): a passing local
 * quick-tier run on the pushed tree (D3), and for a subagent's push the scope and test-integrity
 * guards (D6, D7), for every branch the push updates. Returns a deny reason or null. A repository
 * without `scripts/ci-local.mjs` (a branch from before local CI) skips the local CI check.
 */
function pushChecks(ev, where, input, env, slice) {
	// Before the targets: a force push, a delete or an --all/--mirror push has no branch targets.
	if (input.agent_id) {
		const deny = agentPushDeny(ev.args);
		if (deny) return deny;
	}
	const targets = pushTargets(ev.args);
	if (!targets.length) return null;
	const top = tryRun("git", ["rev-parse", "--show-toplevel"], where)?.trim();
	if (!top) return null;
	for (const target of targets) {
		const deny = targetChecks(target, where, top, input, env, slice);
		if (deny) return deny;
	}
	return null;
}

/** pushChecks for one branch the push updates. */
function targetChecks(target, where, top, input, env, slice) {
	const runner = join(top, "scripts", "ci-local.mjs");
	if (!escaped(env, "GIANO_LOCAL_CI", "skip") && existsSync(runner)) {
		const r = spawnSync(
			process.execPath,
			[runner, "verify", "--tier", "quick", "--rev", target.source],
			{ cwd: where, encoding: "utf8", timeout: Math.max(2000, slice()) },
		);
		if (r.status !== 0)
			return `[pr-pipeline] No passing local CI run for this commit's tree. Run \`node scripts/ci-local.mjs\` (quick tier) and push again once it passes.${r.status === 1 ? "" : ` (The check could not finish: ${(r.stderr || r.error?.message || "").trim().slice(0, 200)})`} Push without it only if the developer says so, with GIANO_LOCAL_CI=skip.`;
	}
	if (!input.agent_id) return null;
	const branch = target.branch ?? currentBranch(where);
	if (!branch) return null;
	let found;
	try {
		const base = prBase(branch, where);
		// The PR's files are origin/<base>...origin/<branch>: both must be current.
		for (const ref of [branch, base])
			tryRun(
				"git",
				["fetch", "-q", "origin", ref],
				where,
				Math.max(1000, slice()),
			);
		found = guardPush(where, { rev: target.source, branch, base });
	} catch (err) {
		return `[pr-pipeline] The scope and test guards could not run (${err.message.slice(0, 160)}). Report this to the developer instead of pushing.`;
	}
	const reasons = [];
	if (found.scope.length && !escaped(env, "GIANO_SCOPE_APPROVED", "1"))
		reasons.push(
			`These files are outside the PR's scope (D6):\n- ${found.scope.join("\n- ")}\nReport the change as a decision. Push it only after the developer approves, with GIANO_SCOPE_APPROVED=1.`,
		);
	if (found.tests.length && !escaped(env, "GIANO_TEST_CHANGE_APPROVED", "1"))
		reasons.push(
			`These changes weaken tests or checks (D7):\n- ${found.tests.join("\n- ")}\nReport them as a decision. Push only after the developer approves, with GIANO_TEST_CHANGE_APPROVED=1.`,
		);
	return reasons.length ? `[pr-pipeline] ${reasons.join("\n\n")}` : null;
}

/**
 * After a push, publish each pushed commit's local CI result as a commit status (D3):
 * `local-ci/quick`, and `local-ci/full` too when the tree has a full stamp.
 */
export function statusesFor(stamp) {
	if (!stamp || !["quick", "full"].includes(stamp.tier)) return [];
	const jobs = (stamp.jobs ?? []).map((j) => j.id);
	const description =
		`Local ${stamp.tier} run passed: ${jobs.length} job(s)`.slice(0, 140);
	return (stamp.tier === "full" ? ["quick", "full"] : ["quick"]).map(
		(tier) => ({
			context: `local-ci/${tier}`,
			state: "success",
			description,
		}),
	);
}

/** Time the post-bash hook may spend posting statuses, below its 30 s timeout in .claude/settings.json. */
export const POST_BASH_BUDGET_MS = 20_000;

/**
 * Post the local CI statuses of every commit a push in the command updated a branch to. Each step
 * stops at `deadline`, so the hook ends before Claude Code kills it; `local-ci/full`, which the ready
 * gate needs, is posted first.
 */
function postLocalCiStatus(
	input,
	deadline = Date.now() - process.uptime() * 1000 + POST_BASH_BUDGET_MS,
) {
	const left = () => Math.min(8_000, deadline - Date.now());
	for (const ev of classify(input.tool_input?.command ?? "")) {
		if (ev.kind !== "push") continue;
		const where = ev.cwd ? resolve(input.cwd, ev.cwd) : input.cwd;
		const top = tryRun("git", ["rev-parse", "--show-toplevel"], where)?.trim();
		const runner = top && join(top, "scripts", "ci-local.mjs");
		if (!runner || !existsSync(runner)) continue;
		for (const target of pushTargets(ev.args)) {
			if (left() < 1000) return;
			const sha = tryRun(
				"git",
				["rev-parse", "--verify", "-q", `${target.source}^{commit}`],
				where,
			)?.trim();
			if (!sha) continue;
			let stamp = null;
			for (const tier of ["full", "quick"]) {
				if (left() < 1000) return;
				const r = spawnSync(
					process.execPath,
					[runner, "verify", "--tier", tier, "--rev", sha, "--json"],
					{ cwd: where, encoding: "utf8", timeout: left() },
				);
				if (r.status === 0) {
					try {
						stamp = JSON.parse(r.stdout);
					} catch {}
					break;
				}
			}
			for (const st of statusesFor(stamp).reverse()) {
				if (left() < 1000) return;
				tryRun(
					"gh",
					[
						"api",
						"-X",
						"POST",
						`repos/{owner}/{repo}/statuses/${sha}`,
						"-f",
						`state=${st.state}`,
						"-f",
						`context=${st.context}`,
						"-f",
						`description=${st.description}`,
					],
					where,
					left(),
				);
			}
		}
	}
}

/** Whether a push rewrites the remote branch (any force form). */
export function isForce(args) {
	return args.some(
		(a) =>
			a === "-f" ||
			a === "--force" ||
			a.startsWith("--force-with-lease") ||
			a.startsWith("--force-if-includes") ||
			/^\+/.test(a),
	);
}

/**
 * Why a pipeline agent may not run this push, or null: agents never force-push, delete a remote
 * branch (`--delete`, `-d`, `--prune`, a `:branch` refspec) or push every ref (`--all`, `--mirror`).
 */
export function agentPushDeny(args) {
	if (isForce(args))
		return "[pr-pipeline] Pipeline agents never force-push. Rebase onto the remote branch and push normally, or report to the developer.";
	const deletes =
		args.some((a) => ["--delete", "-d", "--prune"].includes(a)) ||
		args.some((a) => !a.startsWith("-") && /^\+?:/.test(a));
	if (deletes)
		return "[pr-pipeline] Pipeline agents never delete a remote branch. Report it to the developer instead.";
	if (args.some((a) => ["--all", "--mirror", "--branches"].includes(a)))
		return "[pr-pipeline] Pipeline agents push only the PR branch: `git push origin HEAD:refs/heads/<branch>`, not --all or --mirror.";
	return null;
}

/** Whether a push uses `--force-with-lease=<ref>:<expected sha>`, naming the commit it replaces. */
export function explicitLease(args) {
	return args.some((a) => /^--force-with-lease=[^:]+:[0-9a-f]{7,40}$/.test(a));
}

/** The PR's base branch for a head branch, or main. */
function prBase(branch, cwd) {
	return (
		tryRun(
			"gh",
			["pr", "view", branch, "--json", "baseRefName", "--jq", ".baseRefName"],
			cwd,
			8000,
		)?.trim() || "main"
	);
}

export const READY_CHECK_MS = 40_000;
const LEDGER_SCRIPT = fileURLToPath(
	new URL("../../scripts/pr-ledger.mjs", import.meta.url),
);

/**
 * The reason to deny `gh pr ready` for a PR number or branch, or null to allow it, within
 * `budget` ms.
 */
function readyGate(selector, cwd, budget = PRE_BASH_BUDGET_MS) {
	if (/[$`]/.test(String(selector ?? "")))
		return `[pr-pipeline] Cannot tell which PR \`gh pr ready ${selector}\` marks ready: the shell expands it only when the command runs. Run it with the PR number.`;
	const started = Date.now();
	const left = () => budget - (Date.now() - started);
	if (left() < 10_000)
		return `[pr-pipeline] Not enough time left in the hook to check that the PR may be marked ready. Run \`gh pr ready\` as a command of its own.`;
	let pr;
	try {
		pr = JSON.parse(
			execFileSync(
				"gh",
				[
					"pr",
					"view",
					...(selector ? [String(selector)] : []),
					"--json",
					PR_FIELDS,
				],
				{
					cwd,
					encoding: "utf8",
					stdio: ["ignore", "pipe", "pipe"],
					timeout: Math.min(15_000, left() - 5_000),
				},
			),
		);
	} catch (err) {
		if (/no pull requests? found/i.test(err.stderr ?? ""))
			return `[pr-pipeline] Found no PR for ${selector ? `\`${selector}\`` : "the current branch"}, so the ready gate cannot check it. Run \`gh pr ready <PR number>\`.`;
		return `[pr-pipeline] Could not look up the PR to check that it may be marked ready: ${firstLine(err)}. Try again, or add the label ${OPT_OUT_LABEL} to skip the pipeline.`;
	}
	if (pr.state !== "OPEN" || optedOut(pr)) return null;
	const limit = Math.min(READY_CHECK_MS, left() - 1_000);
	const r = spawnSync(
		process.execPath,
		[LEDGER_SCRIPT, "ready", String(pr.number)],
		{
			cwd,
			encoding: "utf8",
			timeout: limit,
		},
	);
	if (r.status === 0) return null;
	if (r.status === 1) {
		const missing = r.stdout.split("\n").filter((l) => l.startsWith("- "));
		return `[pr-pipeline] PR #${pr.number} stays a draft until both reviews cover its head:\n${missing.join("\n")}\nRun /pr-pipeline finalize, or add the label ${OPT_OUT_LABEL} to skip the pipeline.`;
	}
	const why =
		r.error?.code === "ETIMEDOUT" || r.signal
			? `the check did not finish within ${Math.round(limit / 1000)} s`
			: (r.stderr || r.stdout || `exit ${r.status}`).trim();
	return `[pr-pipeline] PR #${pr.number} stays a draft: the review ledger could not be checked (${why}). Run \`node scripts/pr-ledger.mjs ready ${pr.number}\` to see why, fix it, and try again, or add the label ${OPT_OUT_LABEL} to skip the pipeline.`;
}

const firstLine = (err) =>
	String(err.stderr || err.message || err)
		.trim()
		.split("\n")[0];

/**
 * Take or release a PR's lock. The owner is the worktree the command runs in (each pipeline agent
 * has its own), so a second agent of the same stage, in another worktree, is refused too, and
 * cannot release the first one's lock.
 */
function lockCommand(action, pr, stage, cwd, now = Date.now()) {
	const file = join(stateDir(cwd), `${pr}.lock`);
	const owner =
		tryRun("git", ["rev-parse", "--show-toplevel"], cwd)?.trim() || cwd;
	const read = () => {
		try {
			return readFileSync(file, "utf8");
		} catch {
			return null;
		}
	};
	const isMine = (live) =>
		live && live.stage === stage && (live.owner ?? owner) === owner;
	if (action === "unlock") {
		const live = lockLive(read() ?? "", now);
		if (isMine(live)) rmSync(file, { force: true });
		return {
			code: 0,
			out:
				live && !isMine(live)
					? `#${pr} is held by stage ${live.stage} in ${live.owner ?? "another session"}; left it`
					: `unlocked #${pr} (${stage})`,
		};
	}
	const body = JSON.stringify({
		stage,
		owner,
		pid: process.ppid,
		at: new Date(now).toISOString(),
	});
	// Take the lock with an exclusive create, so two takers cannot both succeed. A stale lock is
	// moved aside first, and put back when another taker replaced it in the meantime.
	for (let attempt = 0; attempt < 5; attempt++) {
		try {
			writeFileSync(file, body, { flag: "wx" });
			return { code: 0, out: `locked #${pr} for ${stage}` };
		} catch (err) {
			if (err.code !== "EEXIST") throw err;
		}
		const content = read();
		if (content === null) continue; // released meanwhile
		const live = lockLive(content, now);
		if (isMine(live)) {
			writeFileSync(file, body); // the holder re-takes its own lock
			return { code: 0, out: `locked #${pr} for ${stage}` };
		}
		if (live)
			return {
				code: 1,
				out: `#${pr} is locked by stage ${live.stage}${live.owner ? ` in ${live.owner}` : ""} since ${live.at}; wait or report`,
			};
		const aside = `${file}.${process.pid}.stale`;
		try {
			renameSync(file, aside);
		} catch {
			continue; // someone else moved it
		}
		if (readFileSync(aside, "utf8") !== content)
			try {
				linkSync(aside, file); // it was a fresh lock: put it back unless a new one exists
			} catch {}
		rmSync(aside, { force: true });
	}
	return { code: 1, out: `#${pr}: could not take the lock; try again` };
}

// ---------------------------------------------------------------------------------------------
// Entry point

async function main([event, ...rest]) {
	if (
		[
			"arm",
			"lock",
			"unlock",
			"declined",
			"finalizing",
			"publish-local-ci",
		].includes(event)
	) {
		const cwd = process.cwd();
		if (event === "publish-local-ci") {
			// Post local-ci/<tier> for a pushed commit whose tree has a stamp (default HEAD), e.g.
			// after a full-tier run on a head an agent already pushed.
			postLocalCiStatus(
				{
					cwd,
					tool_input: {
						command: `git push origin ${rest[0] ?? "HEAD"}:refs/heads/x`,
					},
				},
				Date.now() + 60_000, // a command, not a hook: no hook timeout to stay under
			);
			console.log(
				`published the local CI status of ${rest[0] ?? "HEAD"}, if it has a stamp`,
			);
			return 0;
		}
		if (event === "finalizing") {
			const file = join(stateDir(cwd), `${Number(rest[0])}.finalizing`);
			if (rest[1] === "off") rmSync(file, { force: true });
			else writeFileSync(file, `${new Date().toISOString()}\n`);
			console.log(
				`finalizing #${rest[0]}: ${rest[1] === "off" ? "off" : "on"}`,
			);
			return 0;
		}
		if (event === "arm") {
			console.log(`armed ${rest[0]} wait for PR #${rest[1]}`);
			return 0;
		}
		if (event === "declined") {
			const pr = prView(rest[0], cwd);
			if (pr)
				writeFileSync(
					join(stateDir(cwd), `${pr.number}.suggested`),
					`${pr.headRefOid}\n`,
				);
			console.log(
				`will not suggest finalizing #${rest[0]} again until a new commit`,
			);
			return 0;
		}
		const r = lockCommand(event, Number(rest[0]), rest[1], cwd);
		console.log(r.out);
		return r.code;
	}

	const input = JSON.parse(readFileSync(0, "utf8"));
	if (process.env.GIANO_PR_PIPELINE === "off" || input.tool_name !== "Bash")
		return 0;
	if (event === "pre-bash") {
		const r = onPreBash(input);
		if (r?.deny)
			process.stdout.write(
				JSON.stringify({
					hookSpecificOutput: {
						hookEventName: "PreToolUse",
						permissionDecision: "deny",
						permissionDecisionReason: r.deny,
					},
				}),
			);
		return 0;
	}
	if (event === "post-bash")
		try {
			postLocalCiStatus(input); // for agents' pushes too
		} catch {} // a status only: fail silent
	if (input.agent_id) return 0; // D1: waits and reminders only from the main session.
	if (event === "post-bash-failure") {
		let r = null;
		try {
			r = onPostBashFailure(input);
		} catch {} // a hint only: fail silent
		if (r)
			process.stdout.write(
				JSON.stringify({
					hookSpecificOutput: {
						hookEventName: "PostToolUseFailure",
						additionalContext: r.context,
					},
				}),
			);
		return 0;
	}
	if (event === "post-bash") {
		const r = onPostBash(input);
		if (r)
			process.stdout.write(
				JSON.stringify({
					hookSpecificOutput: {
						hookEventName: "PostToolUse",
						additionalContext: r.context,
					},
				}),
			);
		return 0;
	}
	if (event === "wait") {
		const r = await onWait(input);
		if (r.code === 2)
			await new Promise((w) => process.stderr.write(r.message, w));
		// Waits that are still running (re-armed by the message) must not keep the process alive.
		process.exit(r.code);
	}
	return 0;
}

if (
	process.argv[1] &&
	resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
	main(process.argv.slice(2)).then(
		(code) => {
			process.exitCode = code;
		},
		(err) => {
			// A broken hook must never block work: report and stay silent. (The ready gate catches
			// its own errors and denies.)
			process.stderr.write(`[pr-pipeline] hook error: ${err.message}\n`);
			process.exitCode = 0;
		},
	);
}
