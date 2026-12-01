#!/usr/bin/env node
// PR pipeline hooks (openspec: pr-automation, design D1, D3, D7, D9, D11).
//
// Claude Code runs this script from .claude/settings.json:
//   post-bash  PostToolUse, sync         `gh pr create` without --draft: tell the model to open a draft
//   wait       PostToolUse, asyncRewake  `git push` / `arm ci`: wait for CI on the pushed commit
//                                        `gh pr edit --add-reviewer @copilot` / `arm copilot`: wait for Copilot
//                                        exit 0 = nothing to do (silent), exit 2 = wake the session (stderr)
//   pre-bash   PreToolUse, sync          `git push`: deny when the remote branch has commits we lack
//                                        `gh pr ready`: deny until both reviews cover the head (ledger)
// Agents and the pipeline skill call it directly:
//   arm <ci|copilot> <PR>                a no-op the `wait` hook recognises; how a subagent's push or
//                                        Copilot request gets a wait in the main session (D1)
//   lock <PR> <stage> | unlock <PR> <stage>
//   declined <PR>                        the developer said the PR is not done: stop suggesting finalize
//   finalizing <PR> on|off               while on, green CI also wakes the session (to mark ready)
//
// Hook input from a subagent (it carries agent_id) is ignored: its output would go to the subagent.
// GIANO_PR_PIPELINE=off or the PR label ai-pipeline:off turns everything off. No dependencies.

import { execFileSync } from "node:child_process";
import {
	existsSync,
	mkdirSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
	gitMeasure,
	pipelineCommits,
	readiness,
	readLedger,
} from "../../scripts/pr-ledger.mjs";

export const OPT_OUT_LABEL = "ai-pipeline:off";
export const COPILOT_BOT = "copilot-pull-request-reviewer[bot]";
export const POLL_MS = 30_000;
export const CI_DEADLINE_MS = 110 * 60_000;
export const COPILOT_DEADLINE_MS = 60 * 60_000;
export const NO_CHECKS_GRACE_MS = 10 * 60_000;
export const LOCK_TTL_MS = 90 * 60_000;

// ---------------------------------------------------------------------------------------------
// Shell command parsing

/** Split a shell command into words and control operators, honouring quotes and escapes. */
export function tokenize(command) {
	const tokens = [];
	let word = null;
	let quote = null;
	const push = () => {
		if (word !== null) tokens.push({ word });
		word = null;
	};
	for (let i = 0; i < command.length; i++) {
		const ch = command[i];
		if (quote) {
			if (ch === quote) quote = null;
			else if (ch === "\\" && quote === '"' && i + 1 < command.length)
				word += command[++i];
			else word += ch;
			continue;
		}
		if (ch === "'" || ch === '"') {
			quote = ch;
			word ??= "";
		} else if (ch === "\\" && i + 1 < command.length) {
			word = (word ?? "") + command[++i];
		} else if (/\s/.test(ch) && ch !== "\n") {
			push();
		} else if (ch === "#" && word === null) {
			while (i + 1 < command.length && command[i + 1] !== "\n") i++;
		} else if ("\n;&|()".includes(ch)) {
			push();
			const two = command.slice(i, i + 2);
			if (two === "&&" || two === "||") i++;
			tokens.push({
				op: ch === "\n" ? ";" : two === "&&" || two === "||" ? two : ch,
			});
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

const GIT_GLOBAL_WITH_VALUE = new Set([
	"-C",
	"-c",
	"--git-dir",
	"--work-tree",
	"--namespace",
]);

/** For `git [globals] push ...`: `{ cwd, args }`, or null. */
function gitPush(argv) {
	if (argv[0] !== "git") return null;
	let i = 1;
	let cwd = null;
	while (i < argv.length && argv[i].startsWith("-")) {
		if (argv[i] === "-C") cwd = argv[i + 1];
		i += GIT_GLOBAL_WITH_VALUE.has(argv[i]) ? 2 : 1;
	}
	return argv[i] === "push" ? { cwd, args: argv.slice(i + 1) } : null;
}

/** The PR number argument of a `gh pr <sub>` command, if one is given as a number or URL. */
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
		if (m) return Number(m[1]);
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

/**
 * Classify a Bash command line into the pipeline events it contains, in order.
 * Each is `{ kind, ... }` with kind push | ready | create | copilot | arm.
 */
export function classify(command) {
	const events = [];
	for (const argv of simpleCommands(command)) {
		const push = gitPush(argv);
		if (push) {
			events.push({ kind: "push", ...push });
			continue;
		}
		if (argv[0] === "gh" && argv[1] === "pr") {
			const args = argv.slice(3);
			if (argv[2] === "ready")
				events.push({
					kind: "ready",
					pr: prArg(args),
					undo: args.includes("--undo"),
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
				events.push({ kind: "copilot", pr: prArg(args) });
			continue;
		}
		const script = argv.findIndex((w) => /(^|\/)pr-pipeline\.mjs$/.test(w));
		if (
			script >= 0 &&
			argv[script + 1] === "arm" &&
			["ci", "copilot"].includes(argv[script + 2])
		) {
			const pr = Number(argv[script + 3]);
			if (Number.isInteger(pr) && pr > 0)
				events.push({ kind: "arm", stage: argv[script + 2], pr });
		}
	}
	return events;
}

/**
 * The branch a `git push` updates: the destination of the last refspec, or null for the current
 * branch. Tags, deletes and `--all`/`--mirror` pushes are not branch updates (`{ skip: true }`).
 */
export function pushTarget(args) {
	if (
		args.some((a) =>
			["--all", "--mirror", "--tags", "--delete", "-d"].includes(a),
		)
	)
		return { skip: true };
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
	if (refspecs.length === 0) return { branch: null, source: "HEAD" };
	const spec = refspecs[refspecs.length - 1].replace(/^\+/, "");
	if (spec.startsWith(":")) return { skip: true };
	const [src, dst = src] = spec.split(":");
	if (dst.startsWith("refs/tags/")) return { skip: true };
	const branch = dst.replace(/^refs\/heads\//, "");
	return { branch: branch === "HEAD" ? null : branch, source: src };
}

// ---------------------------------------------------------------------------------------------
// Decisions over GitHub state (pure)

/** CI state from `gh pr checks --json name,bucket,link,workflow`. Cancelled runs are not failures. */
export function ciState(checks) {
	if (!checks.length) return { state: "none" };
	if (checks.some((c) => c.bucket === "pending")) return { state: "pending" };
	const failed = checks.filter((c) => c.bucket === "fail");
	return failed.length ? { state: "fail", failed } : { state: "pass" };
}

/** Copilot's review of the PR submitted at or after `since` (ms), or undefined. */
export function copilotReview(reviews, since) {
	return reviews.find(
		(r) =>
			r.user?.login === COPILOT_BOT &&
			Date.parse(r.submitted_at) >= since - 60_000,
	);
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

const run = (cmd, args, cwd) =>
	execFileSync(cmd, args, {
		cwd,
		encoding: "utf8",
		stdio: ["ignore", "pipe", "pipe"],
		maxBuffer: 64 * 1024 * 1024,
		timeout: 120_000,
	});
const tryRun = (cmd, args, cwd) => {
	try {
		return run(cmd, args, cwd);
	} catch (err) {
		return err.stdout ?? null;
	}
};
const ghJson = (args, cwd) => {
	const out = tryRun("gh", args, cwd);
	try {
		return out?.trim() ? JSON.parse(out) : null;
	} catch {
		return null;
	}
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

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

function prView(selector, cwd) {
	const args = [
		"pr",
		"view",
		"--json",
		"number,state,isDraft,headRefOid,headRefName,baseRefName,labels,url",
	];
	if (selector) args.splice(2, 0, String(selector));
	const pr = ghJson(args, cwd);
	return pr && pr.state === "OPEN" ? pr : null;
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

function measureFor(pr, entries, cwd) {
	tryRun("git", ["fetch", "-q", "origin", pr.baseRefName, pr.headRefName], cwd);
	return gitMeasure({
		cwd,
		head: pr.headRefOid,
		base: pr.baseRefName,
		exclude: pipelineCommits(entries),
	});
}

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

/** Wait for CI on `sha` of PR `number`. Returns `{ code, message }`. */
export async function ciWait({
	number,
	sha,
	cwd,
	now = Date.now,
	poll = sleep,
	view = prView,
	checks,
	nudge,
	finalizing,
	isAncestor = gitIsAncestor(cwd),
}) {
	const started = now();
	const getChecks =
		checks ??
		(() =>
			ghJson(
				["pr", "checks", String(number), "--json", "name,bucket,link,workflow"],
				cwd,
			) ?? []);
	while (now() - started < CI_DEADLINE_MS) {
		await poll(POLL_MS);
		const pr = view(number, cwd);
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
		const ci = ciState(getChecks());
		if (ci.state === "pending") continue;
		if (ci.state === "none") {
			if (now() - started < NO_CHECKS_GRACE_MS) continue;
			return { code: 0, message: "no CI checks reported" };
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
		const n = nudge ? nudge(pr) : null;
		if (n) return { code: 2, message: n };
		if (finalizing?.(number))
			return {
				code: 2,
				message: `[pr-pipeline] CI is green on PR #${number} at ${short(sha)} while it is being finalized. Continue the finalize procedure (pr-pipeline skill): mark it ready if \`node scripts/pr-ledger.mjs ready ${number}\` passes.`,
			};
		return { code: 0, message: "CI green" };
	}
	return { code: 0, message: "CI wait deadline reached" };
}

/** Wait for Copilot's review of PR `number`, requested at `since`. */
export async function copilotWait({
	number,
	cwd,
	since,
	now = Date.now,
	poll = sleep,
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
	while (now() - since < COPILOT_DEADLINE_MS) {
		await poll(POLL_MS);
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

async function onWait(input) {
	const cwd = input.cwd;
	for (const ev of classify(input.tool_input?.command ?? "")) {
		if (ev.kind === "push" || (ev.kind === "arm" && ev.stage === "ci")) {
			let pr;
			if (ev.kind === "arm") pr = prView(ev.pr, cwd);
			else {
				const target = pushTarget(ev.args);
				if (target.skip) continue;
				const where = ev.cwd ? resolve(cwd, ev.cwd) : cwd;
				pr = prView(target.branch ?? currentBranch(where), where);
				if (pr)
					pr.pushed = tryRun(
						"git",
						["rev-parse", "--verify", "-q", `${target.source}^{commit}`],
						where,
					)?.trim();
			}
			if (!pr || optedOut(pr)) continue;
			return ciWait({
				number: pr.number,
				sha: pr.pushed || pr.headRefOid,
				cwd,
				nudge: nudgeFor(cwd),
				finalizing: (n) => existsSync(join(stateDir(cwd), `${n}.finalizing`)),
			});
		}
		if (
			ev.kind === "copilot" ||
			(ev.kind === "arm" && ev.stage === "copilot")
		) {
			const pr = prView(ev.pr ?? currentBranch(cwd), cwd);
			if (!pr || optedOut(pr)) continue;
			return copilotWait({ number: pr.number, cwd, since: Date.now() });
		}
	}
	return { code: 0 };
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

function onPreBash(input) {
	const cwd = input.cwd;
	for (const ev of classify(input.tool_input?.command ?? "")) {
		if (ev.kind === "push" && !input.agent_id) {
			const target = pushTarget(ev.args);
			if (target.skip) continue;
			const where = ev.cwd ? resolve(cwd, ev.cwd) : cwd;
			const branch = target.branch ?? currentBranch(where);
			if (!branch) continue;
			tryRun("git", ["fetch", "-q", "origin", branch], where);
			if (
				tryRun(
					"git",
					["rev-parse", "-q", "--verify", `refs/remotes/origin/${branch}`],
					where,
				) === null
			)
				continue;
			const foreign = foreignCommits(
				tryRun("git", ["cherry", "HEAD", `origin/${branch}`], where) ?? "",
			);
			if (foreign.length) {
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
			const pr = prView(ev.pr ?? currentBranch(cwd), cwd);
			if (!pr || optedOut(pr)) continue;
			const { ledger } = readLedger(pr.number);
			const result = readiness(ledger.entries, {
				head: pr.headRefOid,
				measure: measureFor(pr, ledger.entries, cwd),
			});
			if (!result.ready)
				return {
					deny: `[pr-pipeline] PR #${pr.number} stays a draft until both reviews cover its head:\n- ${result.missing.join("\n- ")}\nRun /pr-pipeline finalize, or add the label ${OPT_OUT_LABEL} to skip the pipeline.`,
				};
		}
	}
	return null;
}

function lockCommand(action, pr, stage, cwd, now = Date.now()) {
	const file = join(stateDir(cwd), `${pr}.lock`);
	const live = existsSync(file)
		? lockLive(readFileSync(file, "utf8"), now)
		: null;
	if (action === "unlock") {
		if (live && live.stage === stage) rmSync(file);
		return { code: 0, out: `unlocked #${pr} (${stage})` };
	}
	if (live && live.stage !== stage)
		return {
			code: 1,
			out: `#${pr} is locked by stage ${live.stage} since ${live.at}; wait or report`,
		};
	writeFileSync(
		file,
		JSON.stringify({
			stage,
			pid: process.ppid,
			at: new Date(now).toISOString(),
		}),
	);
	return { code: 0, out: `locked #${pr} for ${stage}` };
}

// ---------------------------------------------------------------------------------------------
// Entry point

async function main([event, ...rest]) {
	if (["arm", "lock", "unlock", "declined", "finalizing"].includes(event)) {
		const cwd = process.cwd();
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
	if (input.agent_id) return 0; // D1: waits and reminders only from the main session.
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
		if (r.code === 2) process.stderr.write(r.message);
		return r.code;
	}
	return 0;
}

if (resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
	main(process.argv.slice(2)).then(
		(code) => {
			process.exitCode = code;
		},
		(err) => {
			// A broken hook must never block work: report and stay silent.
			process.stderr.write(`[pr-pipeline] hook error: ${err.message}\n`);
			process.exitCode = 0;
		},
	);
}
