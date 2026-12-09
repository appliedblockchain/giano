#!/usr/bin/env node
// PR review ledger (openspec: pr-automation, design D4).
//
//   node scripts/pr-ledger.mjs show <PR>
//   node scripts/pr-ledger.mjs record <PR> --stage internal|copilot|archive|ci --sha <sha> --outcome <outcome>
//        [--effort high] [--fixed N] [--deferred N] [--replied N] [--repeats N] [--fix-commits a,b] [--review-id ID]
//        [--change NAME] [--notes TEXT]
//   node scripts/pr-ledger.mjs covers <PR> <internal|copilot> [--effort high]   exit 0 covered, 1 not
//   node scripts/pr-ledger.mjs ready <PR>                                      exit 0 ready to mark, 1 not
//        (the reviews, merge danger and decisions cover the head, and its GitHub CI is green)
//   node scripts/pr-ledger.mjs threads <PR> [--review ID]   the PR's review threads (only review ID's),
//                                                    and with --review its body, as JSON; comments
//                                                    from untrusted accounts are replaced (trustedAuthor)
//   node scripts/pr-ledger.mjs copilot-next <PR>     prints "<action> <round>: <reason>", action is
//                                                    request | done | wait | exhausted
//
// The ledger is one PR comment that starts with LEDGER_MARKER and holds a table and a JSON block.
// It records which reviews ran on which commit, so no session or teammate runs a review twice.
// `covers` measures the change since the reviewed commit, without the pipeline's own fix commits,
// and calls it substantial above SUBSTANTIAL_LINES or when it touches CONTRACTS_PREFIX. A fix
// commit's lines do not count, but its changes under CONTRACTS_PREFIX do: no one reviewed them. A `ci`
// entry is not a review: it only records the CI fixer's commits, so they are left out too.
// Copilot runs in rounds (design D12): after a round with comments is addressed, Copilot is asked
// again, up to MAX_COPILOT_ROUNDS reviews per finalize. When the last allowed round still had
// comments, the developer decides, and an `accepted` copilot entry records their sign-off.
// No dependencies; GitHub through `gh`, history through `git`.

import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

export const LEDGER_MARKER = "<!-- giano-pr-ledger v1 -->";
export const SUBSTANTIAL_LINES = 300;
export const CONTRACTS_PREFIX = "packages/contracts/src/";
export const STAGES = [
	"finalize",
	"internal",
	"security",
	"copilot",
	"archive",
	"ci",
	"classify",
	"door",
];
export const OUTCOMES = [
	"clean",
	"fixed",
	"decisions-pending",
	"archived",
	"accepted",
	"started",
	"one-way",
	"two-way",
];
export const MAX_COPILOT_ROUNDS = 3;
export const LABELS = {
	internal: "ai-review:high",
	copilot: "ai-review:copilot",
	security: "ai-review:security",
};

// ---------------------------------------------------------------------------------------------
// Ledger document

/** Parse a ledger comment body. Returns `{ entries }`, or null when the body is not a ledger. */
export function parseLedger(body) {
	if (typeof body !== "string" || !body.startsWith(LEDGER_MARKER)) return null;
	// A comment edited in the GitHub web UI comes back with CRLF line endings.
	const match = body.match(/```json\r?\n([\s\S]*?)\r?\n```/);
	if (!match) throw new Error("ledger comment has no JSON block");
	const data = JSON.parse(match[1]);
	if (!Array.isArray(data.entries))
		throw new Error("ledger JSON has no entries array");
	return { entries: data.entries };
}

const short = (sha) => (sha ? sha.slice(0, 8) : "");

/** Render the ledger as a comment body: a readable table plus the authoritative JSON. */
export function renderLedger(ledger) {
	const rows = ledger.entries.map((e) =>
		[
			e.stage +
				(e.change ? ` (${e.change})` : "") +
				(e.round ? ` (round ${e.round})` : ""),
			e.effort ?? "",
			`\`${short(e.sha)}\``,
			e.outcome,
			e.fixed ?? "",
			e.deferred ?? "",
			e.at,
		].join(" | "),
	);
	return [
		LEDGER_MARKER,
		"### PR pipeline ledger",
		"",
		"| Stage | Effort | Commit | Outcome | Fixed | Deferred | At |",
		"|---|---|---|---|---|---|---|",
		...rows.map((r) => `| ${r} |`),
		"",
		"Written by `scripts/pr-ledger.mjs` (openspec `pr-automation`). Change it only through the script.",
		"",
		"<details><summary>Ledger data</summary>",
		"",
		"```json",
		JSON.stringify({ entries: ledger.entries }, null, 2),
		"```",
		"",
		"</details>",
	].join("\n");
}

/** Validate an entry before it is recorded. Throws with the first problem. */
export function validateEntry(entry) {
	if (!STAGES.includes(entry.stage))
		throw new Error(`stage must be one of ${STAGES.join(", ")}`);
	if (!/^[0-9a-f]{40}$/.test(entry.sha ?? ""))
		throw new Error("sha must be a full 40-character commit SHA");
	if (!OUTCOMES.includes(entry.outcome))
		throw new Error(`outcome must be one of ${OUTCOMES.join(", ")}`);
	if (entry.stage === "internal" && !entry.effort)
		throw new Error("an internal entry needs --effort");
	if (entry.stage === "archive" && !entry.change)
		throw new Error("an archive entry needs --change");
	if (entry.outcome === "accepted" && entry.stage !== "copilot")
		throw new Error("only a copilot entry can be accepted");
	const doorOutcome = ["one-way", "two-way"].includes(entry.outcome);
	if (["classify", "door"].includes(entry.stage) !== doorOutcome)
		throw new Error(
			"classify and door entries, and only they, have the outcome one-way or two-way",
		);
	if (entry.stage === "door" && entry.outcome !== "two-way")
		throw new Error(
			"a door entry is the developer's override: its outcome is two-way",
		);
	if (entry.stage === "door" && !entry.rules?.length)
		throw new Error("a door override needs --rules <reason ids>");
	if (
		entry.stage === "classify" &&
		entry.outcome === "one-way" &&
		!entry.rules?.length
	)
		throw new Error("a one-way classification needs --rules <reason ids>");
	if ((entry.stage === "finalize") !== (entry.outcome === "started"))
		throw new Error(
			"a finalize entry, and only a finalize entry, has the outcome started",
		);
	if (entry.stage === "ci" && entry.outcome !== "fixed")
		throw new Error("a ci entry records fixes: its outcome is fixed");
	if (entry.stage === "ci" && !entry.fixCommits?.length)
		throw new Error("a ci entry needs --fix-commits");
	for (const c of entry.fixCommits ?? [])
		if (!/^[0-9a-f]{40}$/.test(c))
			throw new Error(`fix commit ${c} is not a full SHA`);
}

/** The latest entry of a stage (and effort, when given), or undefined. */
export function latest(entries, stage, effort) {
	for (let i = entries.length - 1; i >= 0; i--) {
		const e = entries[i];
		if (e.stage === stage && (!effort || e.effort === effort)) return e;
	}
	return undefined;
}

/** Every commit the pipeline itself made (review fixes, archives, CI fixes), across all entries. */
export function pipelineCommits(entries) {
	return new Set(entries.flatMap((e) => e.fixCommits ?? []));
}

// ---------------------------------------------------------------------------------------------
// Coverage

/** Whether a measured change since the reviewed commit is substantial. */
export function isSubstantial(change) {
	if (change.unknown) return { substantial: true, reason: change.unknown };
	const contracts = change.paths.filter((p) => p.startsWith(CONTRACTS_PREFIX));
	if (contracts.length > 0)
		return {
			substantial: true,
			reason: `changes under ${CONTRACTS_PREFIX}: ${contracts.join(", ")}`,
		};
	if (change.lines > SUBSTANTIAL_LINES)
		return {
			substantial: true,
			reason: `${change.lines} changed lines (more than ${SUBSTANTIAL_LINES})`,
		};
	return {
		substantial: false,
		reason: `${change.lines} changed lines since, none under ${CONTRACTS_PREFIX}`,
	};
}

/**
 * CI state from `gh pr checks --json name,bucket,link,workflow`. Cancelled runs are not failures,
 * and a cancelled duplicate of a job that passed is ignored; any other cancelled check leaves CI
 * without a result, so it is `cancelled`, not green. The `local-ci` status that a push posts itself
 * (and the `local-ci/quick` and `local-ci/full` of the earlier tiered runner) is not GitHub CI and
 * never counts: right after a push it may be the only check. A skipped check is no result either: on
 * a draft, Docker, E2E and CodeQL report as skipped at once, before `ci.yml` may be queued, so a
 * list of skipped checks only is `none`.
 */
export function ciState(all) {
	const checks = all.filter(
		(c) =>
			!(!c.workflow && /^local-ci(\/|$)/.test(c.name ?? "")) &&
			c.bucket !== "skipping",
	);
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

/** One line on CI that is not green, for the readiness list. */
function ciMissing(ci) {
	const names = (cs) =>
		cs
			.map((c) => `${c.workflow ? `${c.workflow} / ` : ""}${c.name}`)
			.join(", ");
	if (ci.state === "none") return "CI: no checks reported on the head yet";
	if (ci.state === "pending") return "CI: still running on the head";
	if (ci.state === "fail")
		return `CI: failing on the head: ${names(ci.failed)}`;
	if (ci.state === "cancelled")
		return `CI: cancelled on the head, so not green: ${names(ci.cancelled)}`;
	if (ci.state === "unknown") return `CI: could not be read (${ci.error})`;
	return null;
}

/**
 * Decide whether `stage` is covered on `head`. `measure(sha)` returns the change from `sha` to
 * head without the pipeline's own commits: `{ lines, paths }` or `{ unknown: reason }`.
 */
export function coverage(entries, stage, { effort, head, measure }) {
	const entry = latest(entries, stage, effort);
	const label = stage + (effort ? ` (effort ${effort})` : "");
	if (!entry)
		return { covered: false, reason: `no ${label} review in the ledger` };
	if (entry.sha === head)
		return {
			covered: true,
			entry,
			reason: `${label} review ran on the head ${short(head)}`,
		};
	const verdict = isSubstantial(measure(entry.sha));
	return verdict.substantial
		? {
				covered: false,
				entry,
				reason: `${label} review ran on ${short(entry.sha)}, but since then: ${verdict.reason}`,
			}
		: {
				covered: true,
				entry,
				reason: `${label} review ran on ${short(entry.sha)}; ${verdict.reason}`,
			};
}

/** The entries after the latest internal entry: the current finalize. */
function sinceInternal(entries) {
	let i = entries.length - 1;
	while (i >= 0 && entries[i].stage !== "internal") i--;
	return entries.slice(i + 1);
}

/**
 * The entries of the current finalize: after the latest `finalize` entry, or the whole ledger when
 * there is none (ledgers written before finalize entries existed).
 */
function sinceFinalize(entries) {
	let i = entries.length - 1;
	while (i >= 0 && entries[i].stage !== "finalize") i--;
	return entries.slice(i + 1);
}

/**
 * Copilot reviews in the current finalize: distinct review IDs, `accepted` entries left out. A
 * second internal review within the same finalize does not reset the count (MAX_COPILOT_ROUNDS
 * is per finalize).
 */
export function copilotRounds(entries) {
	const reviews = sinceFinalize(entries).filter(
		(e) => e.stage === "copilot" && e.outcome !== "accepted",
	);
	return new Set(reviews.map((e, i) => e.reviewId ?? `entry-${i}`)).size;
}

/**
 * The next Copilot step of the current finalize (D12):
 * - `request`: ask Copilot for review `round` (none yet, or the last round had comments and
 *   rounds are left, or a clean review or an acceptance is out of date);
 * - `done`: the last review was clean, or the developer accepted, and that still covers the head;
 * - `wait`: the developer must answer the last round's decisions first;
 * - `exhausted`: MAX_COPILOT_ROUNDS reviews ran and the last still had comments.
 * Only entries of the current finalize after its latest internal review count.
 */
export function copilotNext(entries, { head, measure }) {
	const rounds = copilotRounds(entries);
	const current = sinceFinalize(entries);
	const last = sinceInternal(current)
		.filter((e) => e.stage === "copilot")
		.at(-1);
	const more = (why) =>
		rounds < MAX_COPILOT_ROUNDS
			? { action: "request", round: rounds + 1, reason: why }
			: {
					action: "exhausted",
					round: rounds,
					reason: `${why}, and all ${MAX_COPILOT_ROUNDS} Copilot rounds are used: the developer decides`,
				};
	if (!last)
		return rounds === 0
			? {
					action: "request",
					round: 1,
					reason: "no Copilot review since the internal review",
				}
			: more(
					`no Copilot review since the latest internal review (${rounds} round(s) used)`,
				);
	if (last.outcome === "decisions-pending")
		return {
			action: "wait",
			round: rounds,
			reason: `Copilot round ${rounds} has decisions pending (${last.notes ?? "see the ledger"})`,
		};
	if (last.outcome === "clean" || last.outcome === "accepted") {
		// An acceptance covers the commit it was given on, like a clean round.
		const what =
			last.outcome === "accepted"
				? `the developer accepted the PR after ${rounds} Copilot round(s)`
				: `Copilot round ${rounds} was clean`;
		if (last.sha === head)
			return { action: "done", round: rounds, reason: `${what} on the head` };
		const verdict = isSubstantial(measure(last.sha));
		return verdict.substantial
			? more(`${what}, but since then: ${verdict.reason}`)
			: { action: "done", round: rounds, reason: `${what}; ${verdict.reason}` };
	}
	return more(`Copilot round ${rounds} had comments`);
}

/**
 * The merge-danger classification of `head`: the latest classify entry recorded on it by the
 * merge-danger skill, as `{ door, reasons: [{ id }] }`, or null when the head is not classified.
 */
export function doorClassification(entries, head) {
	const e = entries
		.filter((x) => x.stage === "classify" && x.sha === head)
		.at(-1);
	return e
		? { door: e.outcome, reasons: (e.rules ?? []).map((id) => ({ id })) }
		: null;
}

/**
 * The conditions under which the pipeline (or anyone through Claude) may mark the PR ready (D9).
 * `door`: `doorClassification` of the head; null when it is not classified.
 */
export function readiness(
	entries,
	{
		head,
		measure,
		door = { door: "two-way", reasons: [] },
		humanReviewer = false,
		ci, // ciState of the head's checks; leave out to skip the CI condition
	},
) {
	const missing = [];
	const red = ci ? ciMissing(ci) : null;
	if (red) missing.push(red);
	const internal = coverage(entries, "internal", {
		effort: "high",
		head,
		measure,
	});
	if (!internal.covered) missing.push(`internal review: ${internal.reason}`);
	const security = coverage(entries, "security", { head, measure });
	if (!security.covered) missing.push(`security review: ${security.reason}`);
	if (!door)
		missing.push(
			"merge danger: the head is not classified; run the merge-danger skill on it",
		);
	if (door?.door === "one-way" && !humanReviewer) {
		const overridden = doorOverrides(entries, head);
		const open = door.reasons.filter((r) => !overridden.includes(r.id));
		if (open.length)
			missing.push(
				`one-way door (${open.map((r) => r.id).join(", ")}): request a human reviewer (gh pr edit <PR> --add-reviewer <login>), or record the developer's override`,
			);
	}
	const copilot = copilotNext(entries, { head, measure });
	if (copilot.action !== "done")
		missing.push(`Copilot review (${copilot.action}): ${copilot.reason}`);
	for (const stage of STAGES) {
		const e = latest(entries, stage);
		if (e?.outcome === "decisions-pending")
			missing.push(
				`${stage}: decisions are pending (${e.notes ?? "see the ledger"})`,
			);
	}
	// A Copilot review's decisions are answered by a later entry for the same review, never by a
	// later review (a new finalize starts new rounds): a review left pending holds the PR.
	const reviews = new Map();
	for (const e of entries)
		if (e.stage === "copilot" && e.reviewId != null) reviews.set(e.reviewId, e);
	const last = latest(entries, "copilot");
	for (const [id, e] of reviews)
		if (e.outcome === "decisions-pending" && e !== last)
			missing.push(
				`copilot: decisions on review ${id} are pending (${e.notes ?? "see the ledger"})`,
			);
	return { ready: missing.length === 0, missing };
}

// ---------------------------------------------------------------------------------------------
// Measuring the change since a commit

/**
 * Parse `git diff` output into a map of path to the list of its +/- lines. With `context`, a
 * hunk's context lines (` line`) are kept too, in order, so an edit can be told from the same
 * edit somewhere else in the file.
 */
export function patchLines(diff, { context = false } = {}) {
	const body = context ? /^[ +-]/ : /^[+-]/;
	const files = new Map();
	let current = null;
	let inHunk = false; // `---`/`+++` are file headers only before a file's first `@@`
	for (const line of diff.split("\n")) {
		const header = line.match(/^diff --git a\/(.+) b\/(.+)$/);
		if (header) {
			current = header[2];
			files.set(current, []);
			inHunk = false;
		} else if (line.startsWith("@@")) inHunk = true;
		else if (current && inHunk && body.test(line))
			files.get(current).push(line);
	}
	return files;
}

/**
 * Lines and paths that differ between two patches of the same PR (used after a rebase). Each
 * `+line` counts +1 and each `-line` -1 for its path, so patches add up: `extra` holds patches
 * (the pipeline's own commits) that are expected on top of `before` and are not counted.
 * Counting ignores order and place, so under CONTRACTS_PREFIX, where moving a statement changes
 * behaviour, the hunks are also compared in order with their context lines: a reordering, a move,
 * or the same edit made in another function counts too. When the context changed (main changed
 * lines next to the PR's edit), the patches cannot be shown equal, and that counts as well.
 */
export function interdiff(before, after, extra = []) {
	const counts = new Map(); // path -> (line -> signed count)
	const add = (patch, sign) => {
		for (const [path, ls] of patchLines(patch)) {
			const c = counts.get(path) ?? new Map();
			counts.set(path, c);
			for (const l of ls) {
				const n = (l[0] === "+" ? 1 : -1) * sign;
				c.set(l.slice(1), (c.get(l.slice(1)) ?? 0) + n);
			}
		}
	};
	add(before, 1);
	for (const p of extra) add(p, 1);
	add(after, -1);
	const ordered = (patches, path) =>
		patches.flatMap((p) => patchLines(p, { context: true }).get(path) ?? []);
	let lines = 0;
	const paths = [];
	for (const [path, c] of counts) {
		let delta = [...c.values()].reduce((s, n) => s + Math.abs(n), 0);
		if (delta === 0 && path.startsWith(CONTRACTS_PREFIX)) {
			const was = ordered([before, ...extra], path);
			const now = ordered([after], path);
			// Over the longer of the two, so lines only one side has (a first edit) count.
			for (let i = 0; i < Math.max(was.length, now.length); i++)
				if (was[i] !== now[i]) delta++;
		}
		if (delta > 0) {
			lines += delta;
			paths.push(path);
		}
	}
	return { lines, paths };
}

/** Sum `git show --numstat` output: `added<TAB>deleted<TAB>path` per line (binary shows `-`). */
export function sumNumstat(text) {
	let lines = 0;
	const paths = new Set();
	for (const row of text.split("\n")) {
		const m = row.match(/^(\d+|-)\t(\d+|-)\t(.+)$/);
		if (!m) continue;
		lines +=
			(m[1] === "-" ? 0 : Number(m[1])) + (m[2] === "-" ? 0 : Number(m[2]));
		paths.add(m[3]);
	}
	return { lines, paths: [...paths] };
}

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

/** The patch IDs in `git log -p` / `git show` output (each commit headed `commit <sha>`). */
function patchIds(cwd, patches) {
	const out = execFileSync("git", ["patch-id", "--stable"], {
		cwd,
		input: patches,
		encoding: "utf8",
		maxBuffer: 256 * 1024 * 1024,
	});
	return out
		.split("\n")
		.filter(Boolean)
		.map((l) => l.split(" ")[0]);
}

const available = (cwd, sha) => {
	if (tryGit(cwd, "cat-file", "-e", `${sha}^{commit}`) === null)
		tryGit(cwd, "fetch", "-q", "origin", sha);
	return tryGit(cwd, "cat-file", "-e", `${sha}^{commit}`) !== null;
};

/**
 * The patches of the pipeline's commits that are in `range` (matched by patch ID, so rebased
 * copies count) and not in `reviewedRange`: what the PR gained since the review that is not a
 * developer change.
 */
function pipelinePatches(cwd, exclude, reviewedRange, range) {
	const log = (r) =>
		git(
			cwd,
			"log",
			"-p",
			"--no-renames",
			"--no-merges",
			"--format=commit %H",
			r,
		);
	const reviewed = new Set(patchIds(cwd, log(reviewedRange)));
	const now = new Set(patchIds(cwd, log(range)));
	const patches = [];
	for (const c of exclude) {
		if (!available(cwd, c)) continue;
		const patch = git(cwd, "show", "--no-renames", "--format=commit %H", c);
		const [id] = patchIds(cwd, patch);
		if (id && now.has(id) && !reviewed.has(id)) patches.push(patch);
	}
	return patches;
}

/** A `measure` function over local git history, for the PR's head and base branch. */
export function gitMeasure({ cwd, head, base, exclude }) {
	return (sha) => {
		if (!available(cwd, sha))
			return { unknown: `the reviewed commit ${short(sha)} is not available` };
		const isAncestor =
			tryGit(cwd, "merge-base", "--is-ancestor", sha, head) !== null;
		const merges = isAncestor
			? git(cwd, "rev-list", "--merges", `${sha}..${head}`).trim()
			: "";
		if (isAncestor && !merges) {
			const commits = git(cwd, "rev-list", `${sha}..${head}`)
				.split("\n")
				.filter(Boolean);
			let total = { lines: 0, paths: [] };
			for (const c of commits) {
				const s = sumNumstat(
					git(cwd, "show", "--numstat", "--no-renames", "--format=", c),
				);
				if (exclude.has(c)) {
					// A pipeline commit's lines are left out, its contract changes are not.
					s.lines = 0;
					s.paths = s.paths.filter((p) => p.startsWith(CONTRACTS_PREFIX));
				}
				total = {
					lines: total.lines + s.lines,
					paths: [...new Set([...total.paths, ...s.paths])],
				};
			}
			return total;
		}
		// Rebased or merged: compare the PR's patch then and now, with the pipeline's commits since
		// the review (fixes, the archive move) added to the patch then.
		const mbBefore = git(cwd, "merge-base", sha, `origin/${base}`).trim();
		const mbAfter = git(cwd, "merge-base", head, `origin/${base}`).trim();
		const extra = pipelinePatches(
			cwd,
			exclude,
			`${mbBefore}..${sha}`,
			`${mbAfter}..${head}`,
		);
		const change = interdiff(
			git(cwd, "diff", "--no-renames", mbBefore, sha),
			git(cwd, "diff", "--no-renames", mbAfter, head),
			extra,
		);
		// As above: the pipeline's contract changes count.
		const contracts = extra.flatMap((p) =>
			[...patchLines(p).keys()].filter((path) =>
				path.startsWith(CONTRACTS_PREFIX),
			),
		);
		return {
			lines: change.lines,
			paths: [...new Set([...change.paths, ...contracts])],
		};
	};
}

// ---------------------------------------------------------------------------------------------
// GitHub

const gh = (...args) =>
	execFileSync("gh", args, {
		encoding: "utf8",
		stdio: ["pipe", "pipe", "pipe"],
		maxBuffer: 64 * 1024 * 1024,
	});

function ghJson(args, input) {
	const out = execFileSync("gh", args, {
		encoding: "utf8",
		input,
		stdio: ["pipe", "pipe", "pipe"],
		maxBuffer: 64 * 1024 * 1024,
	});
	return out.trim() ? JSON.parse(out) : null;
}

/** Who may write the ledger. Anyone can comment on a public repo, so other comments are ignored. */
export const LEDGER_AUTHORS = ["OWNER", "MEMBER", "COLLABORATOR"];

/**
 * Whether GitHub user `login` may write to the repository: admin, maintain or write. Needs a `gh`
 * account with push access; on any error the answer is no. Cached per process.
 */
const writers = new Map();
export function canWrite(login) {
	if (!login) return false;
	if (!writers.has(login)) {
		let ok = false;
		try {
			const p = gh(
				"api",
				`repos/{owner}/{repo}/collaborators/${encodeURIComponent(login)}/permission`,
				"--jq",
				".permission",
			).trim();
			ok = ["admin", "maintain", "write"].includes(p);
		} catch {}
		writers.set(login, ok);
	}
	return writers.get(login);
}

/**
 * Whether a GitHub author is someone the pipeline trusts: an owner, member or collaborator by
 * GitHub's author association, or, since a member with private membership can show as
 * CONTRIBUTOR, a user with write access (`writes`). Anyone can comment on or review a public repo.
 */
export function trustedAuthor(association, login, writes = () => false) {
	return LEDGER_AUTHORS.includes(association) || writes(login);
}

/**
 * The ledger among a PR's comments: the first comment with the marker written by a trusted author
 * (trustedAuthor). Returns `{ id, ledger }`, or `{ id: null, ledger: { entries: [] } }`.
 */
export function findLedger(comments, writes = () => false) {
	for (const c of comments) {
		// Only marker comments: a write-access check costs an API call.
		if (typeof c.body !== "string" || !c.body.startsWith(LEDGER_MARKER))
			continue;
		if (!trustedAuthor(c.author_association, c.user?.login, writes)) continue;
		const ledger = parseLedger(c.body);
		if (ledger)
			return {
				id: c.id,
				...(c.updated_at ? { updatedAt: c.updated_at } : {}),
				ledger,
			};
	}
	return { id: null, ledger: { entries: [] } };
}

/** Find the ledger comment on a PR (see findLedger). */
export function readLedger(pr) {
	const pages = ghJson([
		"api",
		"--paginate",
		"--slurp",
		`repos/{owner}/{repo}/issues/${pr}/comments?per_page=100`,
	]);
	return findLedger(pages.flat(), canWrite);
}

/**
 * Append the entry `build(ledger)` makes to the PR's ledger, trying not to lose a concurrent
 * writer's entry: the comment is written only when its `updated_at` is unchanged since it was read,
 * and the write is checked by reading it back; on a conflict the whole step runs again on the new
 * ledger. A ledger comment created at the same time as another one is deleted again. GitHub has no
 * conditional PATCH, so two writers that pass the check at the same moment can still overwrite each
 * other's entry (design D4, Risks).
 */
export function appendEntry(pr, build, attempts = 5) {
	const api = (method, path, body) =>
		ghJson(["api", "-X", method, path, "--input", "-"], body);
	const has = (ledger, entry) =>
		ledger.entries.some((e) => JSON.stringify(e) === JSON.stringify(entry));
	for (let i = 0; i < attempts; i++) {
		const { id, updatedAt, ledger } = readLedger(pr);
		const entry = build(ledger);
		const body = JSON.stringify({
			body: renderLedger({ entries: [...ledger.entries, entry] }),
		});
		if (id) {
			const now = ghJson(["api", `repos/{owner}/{repo}/issues/comments/${id}`]);
			if (now?.updated_at !== updatedAt) continue;
			api("PATCH", `repos/{owner}/{repo}/issues/comments/${id}`, body);
			if (has(readLedger(pr).ledger, entry)) return entry;
		} else {
			const created = api(
				"POST",
				`repos/{owner}/{repo}/issues/${pr}/comments`,
				body,
			);
			if (readLedger(pr).id === created?.id) return entry;
			if (created?.id)
				gh(
					"api",
					"-X",
					"DELETE",
					`repos/{owner}/{repo}/issues/comments/${created.id}`,
				);
		}
	}
	throw new Error(
		`the ledger of #${pr} kept changing during ${attempts} attempts; nothing recorded, try again`,
	);
}

/** The PR head's checks (`gh pr checks`), as ciState reads them. */
function prChecks(pr) {
	try {
		return ghJson([
			"pr",
			"checks",
			String(pr),
			"--json",
			"name,bucket,link,workflow",
		]);
	} catch (err) {
		// `gh pr checks` exits non-zero for failing or pending checks, with the JSON on stdout.
		if (err.stdout?.trim()) return JSON.parse(err.stdout);
		if (/no checks reported/.test(`${err.stderr ?? ""}${err.stdout ?? ""}`))
			return [];
		throw err;
	}
}

/** Copilot's review bot, as GraphQL (`copilot-pull-request-reviewer`) and REST (`…[bot]`) name it. */
const isCopilot = (login) =>
	/^copilot-pull-request-reviewer(\[bot\])?$/i.test(login ?? "");

export const UNTRUSTED_BODY = "[comment from an untrusted account omitted]";

const THREADS_QUERY = `query($owner:String!,$name:String!,$n:Int!,$endCursor:String){repository(owner:$owner,name:$name){pullRequest(number:$n){reviewThreads(first:100,after:$endCursor){pageInfo{hasNextPage endCursor} nodes{id isResolved path line comments(first:50){nodes{databaseId url author{login} authorAssociation body pullRequestReview{databaseId}}}}}}}}`;

/**
 * The review threads in GraphQL result pages, only review `review`'s (its first comment's review)
 * when given. Anyone can comment on a public repo, and the agents act on these threads with the
 * developer's credentials: a comment that is neither Copilot's nor a trusted author's
 * (trustedAuthor) keeps its place but not its text.
 */
export function filterThreads(pages, { review, writes = () => false } = {}) {
	const threads = pages.flatMap(
		(p) => p?.data?.repository?.pullRequest?.reviewThreads?.nodes ?? [],
	);
	return threads
		.filter(
			(t) =>
				review === undefined ||
				t.comments.nodes[0]?.pullRequestReview?.databaseId === review,
		)
		.map((t) => ({
			id: t.id,
			isResolved: t.isResolved,
			path: t.path,
			line: t.line,
			comments: t.comments.nodes.map((c) => {
				const login = c.author?.login ?? null;
				const trusted =
					isCopilot(login) || trustedAuthor(c.authorAssociation, login, writes);
				return {
					databaseId: c.databaseId,
					url: c.url,
					author: login,
					review: c.pullRequestReview?.databaseId ?? null,
					trusted,
					body: trusted ? c.body : UNTRUSTED_BODY,
				};
			}),
		}));
}

/** The `gh` account's own login: its comments are the developer's (or the agents' replies). */
let self;
function ghUser() {
	if (self === undefined) {
		try {
			self = gh("api", "user", "--jq", ".login").trim().toLowerCase() || null;
		} catch {
			self = null;
		}
	}
	return self;
}

/** canWrite, or the `gh` account itself. */
const writesOrSelf = (login) =>
	(!!login && login.toLowerCase() === ghUser()) || canWrite(login);

function readThreads(pr, review) {
	const pages = ghJson([
		"api",
		"graphql",
		"--paginate",
		"--slurp",
		"-F",
		"owner={owner}",
		"-F",
		"name={repo}",
		"-F",
		`n=${pr}`,
		"-f",
		`query=${THREADS_QUERY}`,
	]);
	const out = {
		threads: filterThreads(pages ?? [], { review, writes: writesOrSelf }),
	};
	if (review !== undefined) {
		const r = ghJson([
			"api",
			`repos/{owner}/{repo}/pulls/${pr}/reviews/${review}`,
		]);
		const login = r?.user?.login;
		const trusted =
			isCopilot(login) ||
			trustedAuthor(r?.author_association, login, writesOrSelf);
		out.review = {
			id: review,
			author: login ?? null,
			trusted,
			body: trusted ? (r?.body ?? "") : UNTRUSTED_BODY,
		};
	}
	return out;
}

function prInfo(pr) {
	return ghJson([
		"pr",
		"view",
		String(pr),
		"--json",
		"number,headRefOid,headRefName,baseRefName,isDraft,labels,url",
	]);
}

/**
 * Reason ids the developer overrode on `head` (door entries recorded on it). An override is given
 * for one commit's change: a later commit with the same reason needs its own.
 */
export function doorOverrides(entries, head) {
	return [
		...new Set(
			entries
				.filter((e) => e.stage === "door" && e.sha === head)
				.flatMap((e) => e.rules ?? []),
		),
	];
}

/** Review states that are a reviewer's verdict; a reply to a review thread is a COMMENTED review. */
const VERDICTS = ["APPROVED", "CHANGES_REQUESTED"];

/**
 * Whether a PR has a human reviewer: a requested user or team, or an approving or change-requesting
 * review by a trusted author (trustedAuthor: anyone can review a public repo), from someone other
 * than the PR's author, bots and Copilot. Only collaborators can be requested. The Copilot stage
 * replies to threads as the developer, which GitHub records as the author's COMMENTED reviews:
 * they never count.
 */
export function hasHumanReviewer(
	{ author, reviewRequests = [], reviews = [] },
	writes = () => false,
) {
	const self = author?.login?.toLowerCase();
	const human = (login) =>
		!!login && !/copilot|\[bot\]$/i.test(login) && login.toLowerCase() !== self;
	return (
		reviewRequests.some((r) =>
			r.login ? human(r.login) : !!(r.name || r.slug),
		) ||
		reviews.some(
			(r) =>
				VERDICTS.includes(r.state) &&
				human(r.author?.login) &&
				trustedAuthor(r.authorAssociation, r.author.login, writes),
		)
	);
}

function measureFor(pr, ledger, cwd = process.cwd()) {
	const info = prInfo(pr);
	// The head by its pull ref, which the base repository has for a PR from a fork too; a fork's
	// branch is not on origin, and one failing refspec would fetch nothing.
	tryGit(
		cwd,
		"fetch",
		"-q",
		"origin",
		info.baseRefName,
		`+refs/pull/${info.number}/head:refs/pr-pipeline/pull/${info.number}`,
	);
	return {
		info,
		measure: gitMeasure({
			cwd,
			head: info.headRefOid,
			base: info.baseRefName,
			exclude: pipelineCommits(ledger.entries),
		}),
	};
}

// ---------------------------------------------------------------------------------------------
// CLI

function main(argv) {
	const { values, positionals } = parseArgs({
		args: argv,
		allowPositionals: true,
		options: {
			stage: { type: "string" },
			sha: { type: "string" },
			outcome: { type: "string" },
			effort: { type: "string" },
			fixed: { type: "string" },
			deferred: { type: "string" },
			replied: { type: "string" },
			repeats: { type: "string" },
			"fix-commits": { type: "string" },
			"review-id": { type: "string" },
			change: { type: "string" },
			rules: { type: "string" },
			notes: { type: "string" },
			review: { type: "string" },
		},
	});
	const [command, prArg, stageArg] = positionals;
	const pr = Number(prArg);
	if (!command || !Number.isInteger(pr) || pr <= 0) {
		console.error(
			"usage: pr-ledger.mjs show|record|covers|ready|copilot-next|threads <PR> [...] (see the header of this file)",
		);
		return 2;
	}
	if (command === "threads") {
		const review =
			values.review === undefined ? undefined : Number(values.review);
		if (review !== undefined && !(Number.isInteger(review) && review > 0)) {
			console.error("--review needs a review ID");
			return 2;
		}
		console.log(JSON.stringify(readThreads(pr, review), null, 2));
		return 0;
	}
	const { ledger } = readLedger(pr);

	if (command === "show") {
		console.log(JSON.stringify(ledger, null, 2));
		return 0;
	}
	if (command === "record") {
		const num = (v) => (v === undefined ? undefined : Number(v));
		const entry = Object.fromEntries(
			Object.entries({
				stage: values.stage,
				effort: values.effort,
				sha: values.sha,
				at: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
				outcome: values.outcome,
				fixed: num(values.fixed),
				deferred: num(values.deferred),
				replied: num(values.replied),
				repeats: num(values.repeats),
				fixCommits: values["fix-commits"]?.split(",").filter(Boolean),
				reviewId: num(values["review-id"]),
				change: values.change,
				rules: values.rules?.split(",").filter(Boolean),
				notes: values.notes,
			}).filter(([, v]) => v !== undefined),
		);
		validateEntry(entry);
		appendEntry(pr, (current) => {
			if (entry.stage !== "copilot" || entry.outcome === "accepted")
				return entry;
			const known = sinceFinalize(current.entries).some(
				(e) =>
					e.stage === "copilot" &&
					e.reviewId !== undefined &&
					e.reviewId === entry.reviewId,
			);
			return {
				...entry,
				round: copilotRounds(current.entries) + (known ? 0 : 1),
			};
		});
		const label = LABELS[entry.stage];
		if (label && (entry.stage !== "internal" || entry.effort === "high"))
			gh("pr", "edit", String(pr), "--add-label", label);
		console.log(
			`recorded ${entry.stage} ${entry.outcome} on ${short(entry.sha)} for #${pr}`,
		);
		return 0;
	}
	if (command === "covers") {
		if (!["internal", "security", "copilot"].includes(stageArg)) {
			console.error("covers needs a stage: internal, security or copilot");
			return 2;
		}
		const { info, measure } = measureFor(pr, ledger);
		const result = coverage(ledger.entries, stageArg, {
			effort: values.effort,
			head: info.headRefOid,
			measure,
		});
		console.log(
			`${result.covered ? "covered" : "not covered"}: ${result.reason}`,
		);
		return result.covered ? 0 : 1;
	}
	if (command === "copilot-next") {
		const { info, measure } = measureFor(pr, ledger);
		const r = copilotNext(ledger.entries, { head: info.headRefOid, measure });
		console.log(`${r.action} ${r.round}: ${r.reason}`);
		return 0;
	}
	if (command === "ready") {
		const { info, measure } = measureFor(pr, ledger);
		const result = readiness(ledger.entries, {
			head: info.headRefOid,
			measure,
			door: doorClassification(ledger.entries, info.headRefOid),
			humanReviewer: hasHumanReviewer(
				ghJson([
					"pr",
					"view",
					String(pr),
					"--json",
					"author,reviewRequests,reviews",
				]) ?? {},
				canWrite,
			),
			ci: (() => {
				try {
					return ciState(prChecks(pr) ?? []);
				} catch (err) {
					return {
						state: "unknown",
						error: String(err.stderr || err.message)
							.trim()
							.split("\n")[0],
					};
				}
			})(),
		});
		console.log(
			result.ready
				? `#${pr} may be marked ready`
				: `#${pr} is not ready:\n- ${result.missing.join("\n- ")}`,
		);
		return result.ready ? 0 : 1;
	}
	console.error(`unknown command ${command}`);
	return 2;
}

if (
	process.argv[1] &&
	resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
	try {
		process.exitCode = main(process.argv.slice(2));
	} catch (err) {
		console.error(`pr-ledger: ${err.message}`);
		process.exitCode = 2;
	}
}
