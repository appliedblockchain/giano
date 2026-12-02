import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import {
	chmodSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { LEDGER_MARKER, renderLedger } from "../../scripts/pr-ledger.mjs";
import {
	agentPushDeny,
	CI_DEADLINE_MS,
	COPILOT_BOT,
	COPILOT_DEADLINE_MS,
	ciState,
	ciWait,
	classify,
	commandEnv,
	commandStart,
	copilotRequestedAt,
	copilotReview,
	copilotVerdict,
	copilotWait,
	explicitLease,
	firstWake,
	foreignCommits,
	headMovers,
	isForce,
	LOCK_TTL_MS,
	lockLive,
	MAX_GH_ERRORS,
	pushTargets,
	shouldNudge,
	simpleCommands,
	statusesFor,
	taskCounts,
	tokenize,
	touchedChanges,
	unwrap,
	waitHome,
} from "./pr-pipeline.mjs";

const HOOK = join(dirname(fileURLToPath(import.meta.url)), "pr-pipeline.mjs");
const SHA = "a".repeat(40);
const NEW = "b".repeat(40);

describe("tokenize and simpleCommands", () => {
	it("splits on control operators outside quotes only", () => {
		assert.deepEqual(
			simpleCommands('git commit -m "a && git push" && git push origin feat'),
			[
				["git", "commit", "-m", "a && git push"],
				["git", "push", "origin", "feat"],
			],
		);
	});
	it("drops comments and env assignments", () => {
		assert.deepEqual(simpleCommands("FOO=1 git push # not; this"), [
			["git", "push"],
		]);
	});
	it("handles newlines, pipes and single quotes", () => {
		assert.deepEqual(simpleCommands("echo 'x|y'\ngh pr ready 5 | cat"), [
			["echo", "x|y"],
			["gh", "pr", "ready", "5"],
			["cat"],
		]);
	});
	it("keeps escaped characters", () =>
		assert.deepEqual(
			tokenize("a\\ b").map((t) => t.word),
			["a b"],
		));
	it("joins backslash-newline continuations", () => {
		assert.deepEqual(classify("gh pr ready \\\n  379"), [
			{ kind: "ready", pr: 379, undo: false },
		]);
		assert.deepEqual(simpleCommands("git push \\\n origin feat"), [
			["git", "push", "origin", "feat"],
		]);
		assert.deepEqual(simpleCommands('echo "a\\\nb"'), [["echo", "ab"]]);
		assert.equal(
			classify("gh pr edit \\\n 379 --add-reviewer @copilot")[0].pr,
			379,
		);
	});
	it("skips here-document bodies", () => {
		assert.deepEqual(
			classify(
				"cat > usage.md <<'EOF'\ngh pr ready 7\ngit push\nEOF\ngh pr ready 8",
			),
			[{ kind: "ready", pr: 8, undo: false }],
		);
		assert.deepEqual(
			simpleCommands(
				'git commit -F - <<"MSG" && git push\nfix: gh pr ready 3\nMSG\necho done',
			),
			[
				["git", "commit", "-F", "-"],
				["git", "push"],
				["echo", "done"],
			],
		);
		assert.deepEqual(simpleCommands("cat <<-END\n\tgh pr ready 1\n\tEND\nls"), [
			["cat"],
			["ls"],
		]);
		assert.deepEqual(simpleCommands("cat <<<'gh pr ready 1'\nls"), [
			["cat"],
			["ls"],
		]);
	});
	it("drops redirections with their targets", () => {
		assert.deepEqual(simpleCommands("git push -u origin feat 2>&1"), [
			["git", "push", "-u", "origin", "feat"],
		]);
		assert.deepEqual(simpleCommands("git push origin feat > log.txt"), [
			["git", "push", "origin", "feat"],
		]);
		assert.deepEqual(
			simpleCommands("git push origin feat 2>/dev/null >>out &>all | tee x"),
			[
				["git", "push", "origin", "feat"],
				["tee", "x"],
			],
		);
		assert.deepEqual(simpleCommands("cat <in a2>b c >&2 d <<<s e"), [
			["cat", "a2", "c", "d", "e"],
		]);
		assert.deepEqual(simpleCommands('echo "2>&1" x>y'), [
			["echo", "2>&1", "x"],
		]);
	});
});

describe("classify", () => {
	const kinds = (cmd) => classify(cmd).map((e) => e.kind);
	it("finds a push in a compound command", () =>
		assert.deepEqual(kinds("git add -A && git commit -m x && git push"), [
			"push",
		]));
	it("finds `git -C dir push`", () =>
		assert.deepEqual(
			classify("git -C ../wt push origin HEAD:refs/heads/feat")[0].cwd,
			"../wt",
		));
	it("follows a leading cd into later commands", () => {
		assert.equal(classify("cd ../wt && git push origin HEAD")[0].cwd, "../wt");
		assert.equal(
			classify("cd /abs && git -C sub push 2>&1")[0].cwd,
			"/abs/sub",
		);
		assert.equal(classify("git -C /x push")[0].cwd, "/x");
		assert.equal(classify("git push")[0].cwd, null);
		assert.deepEqual(classify("cd ../wt && gh pr ready"), [
			{ kind: "ready", pr: null, undo: false, cwd: "../wt" },
		]);
		assert.equal(
			classify("cd ~/wt; gh pr edit --add-reviewer @copilot")[0].cwd,
			join(homedir(), "wt"),
		);
	});
	it("ignores look-alikes", () => {
		assert.deepEqual(kinds("echo git push"), []);
		assert.deepEqual(kinds('git commit -m "git push later"'), []);
		assert.deepEqual(kinds("git push-something"), []);
		assert.deepEqual(kinds("gh pr view 5"), []);
	});
	it("sees commands behind shell keywords", () => {
		for (const cmd of [
			"if gh pr ready 7; then echo ready; fi",
			"if true; then gh pr ready 7; fi",
			"while false; do gh pr ready 7; done",
			"! gh pr ready 7",
			"{ gh pr ready 7; }",
		])
			assert.equal(classify(cmd).find((e) => e.kind === "ready")?.pr, 7, cmd);
		assert.equal(
			classify("if git push origin feat; then echo ok; fi")[0].kind,
			"push",
		);
	});
	it("sees through wrappers, paths and nested shells", () => {
		for (const cmd of [
			"env gh pr ready 379",
			"env -i A=1 gh pr ready 379",
			"command gh pr ready 379",
			"time nohup gh pr ready 379",
			"/opt/homebrew/bin/gh pr ready 379",
			'bash -c "gh pr ready 379"',
			"sh -lc 'cd x && gh pr ready 379'",
			"echo $(gh pr ready 379)",
		])
			assert.equal(classify(cmd).find((e) => e.kind === "ready")?.pr, 379, cmd);
		assert.equal(classify("/usr/bin/git push origin feat")[0].kind, "push");
		assert.equal(classify('bash -c "cd ../wt && git push"')[0].cwd, "../wt");
		assert.deepEqual(unwrap(["env", "FOO=1", "node", "x.mjs"]), [
			"node",
			"x.mjs",
		]);
	});
	it("sees a push behind timeout, nice and other wrappers with values", () => {
		for (const cmd of [
			"timeout 120 git push origin HEAD --force",
			"timeout -k 5 -s KILL 2m git push origin HEAD --force",
			"nice -n 10 git push origin HEAD --force",
			"nice git push origin HEAD --force",
			"ionice -c 2 -n 7 git push origin HEAD --force",
			"stdbuf -o L git push origin HEAD --force",
			"caffeinate -i -t 600 git push origin HEAD --force",
			"env -u GIT_DIR -C . A=1 git push origin HEAD --force",
			"sudo -u dev git push origin HEAD --force",
			"env -- git push origin HEAD --force",
			"xargs -n 1 git push origin HEAD --force",
			"time -p timeout 60 git push origin HEAD --force",
		]) {
			const ev = classify(cmd);
			assert.equal(ev[0]?.kind, "push", cmd);
			assert.ok(isForce(ev[0].args), cmd);
		}
	});
	it("keeps a branch selector of gh pr ready and gh pr edit", () => {
		assert.equal(classify("gh pr ready feat/foo")[0].pr, "feat/foo");
		assert.equal(classify("gh pr ready --repo o/r feat/foo")[0].pr, "feat/foo");
		assert.equal(
			classify("gh pr edit feat/foo --add-reviewer @copilot")[0].pr,
			"feat/foo",
		);
	});
	it("reads gh pr ready, with number and --undo", () => {
		assert.deepEqual(classify("gh pr ready 42"), [
			{ kind: "ready", pr: 42, undo: false },
		]);
		assert.deepEqual(classify("gh pr ready --undo"), [
			{ kind: "ready", pr: null, undo: true },
		]);
		assert.equal(
			classify("gh pr ready https://github.com/o/r/pull/9")[0].pr,
			9,
		);
	});
	it("reads gh pr create, draft or not", () => {
		assert.deepEqual(classify('gh pr create --title "t" --body b'), [
			{ kind: "create", draft: false },
		]);
		assert.deepEqual(classify("gh pr create -d -t t"), [
			{ kind: "create", draft: true },
		]);
	});
	it("reads a Copilot review request in its forms", () => {
		assert.deepEqual(classify("gh pr edit 12 --add-reviewer @copilot"), [
			{ kind: "copilot", pr: 12 },
		]);
		assert.deepEqual(classify("gh pr edit --add-reviewer=alice,@Copilot"), [
			{ kind: "copilot", pr: null },
		]);
		assert.deepEqual(classify("gh pr edit 12 --add-reviewer alice"), []);
		assert.deepEqual(classify("gh pr edit 12 --add-label copilot"), []);
	});
	it("reads the request time of a re-armed Copilot wait", () => {
		assert.deepEqual(
			classify(
				"node .claude/hooks/pr-pipeline.mjs arm copilot 8 --since 1700000000000",
			),
			[{ kind: "arm", stage: "copilot", pr: 8, since: 1700000000000 }],
		);
	});
	it("reads arm commands, by relative or absolute path", () => {
		assert.deepEqual(classify("node .claude/hooks/pr-pipeline.mjs arm ci 7"), [
			{ kind: "arm", stage: "ci", pr: 7 },
		]);
		assert.deepEqual(
			classify('node "/x/y/.claude/hooks/pr-pipeline.mjs" arm copilot 8'),
			[{ kind: "arm", stage: "copilot", pr: 8 }],
		);
		assert.deepEqual(
			classify("node .claude/hooks/pr-pipeline.mjs arm ci nope"),
			[],
		);
		assert.deepEqual(
			classify("node .claude/hooks/pr-pipeline.mjs lock 7 ci"),
			[],
		);
	});
});

describe("pushTargets", () => {
	it("defaults to the current branch and HEAD", () =>
		assert.deepEqual(pushTargets([]), [{ branch: null, source: "HEAD" }]));
	it("uses the destination of a refspec", () => {
		assert.deepEqual(pushTargets(["origin", "HEAD:refs/heads/feat/x"]), [
			{ branch: "feat/x", source: "HEAD" },
		]);
		assert.deepEqual(pushTargets(["-u", "origin", "feat"]), [
			{ branch: "feat", source: "feat" },
		]);
		assert.deepEqual(pushTargets(["origin", "+wip:feat"]), [
			{ branch: "feat", source: "wip" },
		]);
	});
	it("returns every refspec of a push, not only the last", () =>
		assert.deepEqual(
			pushTargets(["origin", "HEAD:feat/x", "v1:refs/tags/v1", "other:feat/y"]),
			[
				{ branch: "feat/x", source: "HEAD" },
				{ branch: "feat/y", source: "other" },
			],
		));
	it("skips tags, deletes and mass pushes", () => {
		assert.deepEqual(pushTargets(["origin", "--tags"]), []);
		assert.deepEqual(pushTargets(["origin", ":old"]), []);
		assert.deepEqual(pushTargets(["origin", "v1:refs/tags/v1"]), []);
		assert.deepEqual(pushTargets(["--delete", "origin", "x"]), []);
		assert.deepEqual(pushTargets(["--all", "origin"]), []);
	});
	it("keeps the branches of a push that also sends tags", () =>
		assert.deepEqual(pushTargets(["--tags", "origin", "HEAD:feat"]), [
			{ branch: "feat", source: "HEAD" },
		]));
	it("skips the value of -o", () =>
		assert.deepEqual(
			pushTargets(["-o", "ci.skip", "origin", "feat"])[0].branch,
			"feat",
		));
});

describe("headMovers", () => {
	it("finds commits, amends, rebases and resets beside a push", () => {
		assert.deepEqual(headMovers("git commit -am fix && git push"), [
			"git commit",
		]);
		assert.deepEqual(
			headMovers("git commit --amend --no-edit; git push origin HEAD:feat"),
			["git commit"],
		);
		assert.deepEqual(
			headMovers('bash -c "git -C wt rebase origin/feat && git push"'),
			["git rebase"],
		);
		assert.deepEqual(headMovers("timeout 60 git reset --hard x"), [
			"git reset",
		]);
	});
	it("ignores pushes, reads and look-alikes", () => {
		assert.deepEqual(headMovers("git fetch && git status && git push"), []);
		assert.deepEqual(headMovers('echo "git commit" && git push'), []);
	});
});

describe("GitHub state decisions", () => {
	it("does not call CI green when a job was cancelled", () => {
		const template = ["Build $", "{{ matrix.image.name }}"].join("");
		const r = ciState([
			{ bucket: "pass", workflow: "Docker", name: "Build api" },
			{ bucket: "cancel", workflow: "Docker", name: template },
			{ bucket: "cancel", workflow: "CI", name: "Lint", link: "l" },
		]);
		assert.equal(r.state, "cancelled");
		assert.deepEqual(
			r.cancelled.map((c) => c.name),
			["Lint"],
			"an unexpanded matrix name beside a pass is a cancelled duplicate run",
		);
		assert.equal(
			ciState([
				{ bucket: "pass", workflow: "CI", name: "lint" },
				{ bucket: "cancel", workflow: "CI", name: "e2e" },
			]).state,
			"cancelled",
			"a cancelled job next to another job that passed is not green",
		);
		assert.equal(
			ciState([
				{ bucket: "pass", workflow: "Docker", name: "Build api" },
				{ bucket: "cancel", workflow: "Docker", name: "Build web" },
			]).state,
			"cancelled",
			"one matrix image cancelled, another passed",
		);
		assert.equal(
			ciState([
				{ bucket: "pass", workflow: "Docker", name: "Build api" },
				{ bucket: "cancel", workflow: "Docker", name: "Build api" },
			]).state,
			"pass",
			"a cancelled duplicate of a job that passed is ignored",
		);
	});
	it("reads CI state; cancelled is not a failure", () => {
		assert.deepEqual(ciState([]), { state: "none" });
		assert.equal(
			ciState([{ bucket: "pass" }, { bucket: "pending" }]).state,
			"pending",
		);
		assert.equal(
			ciState([
				{ bucket: "pass" },
				{ bucket: "cancel" },
				{ bucket: "skipping" },
			]).state,
			"pass",
		);
		assert.deepEqual(ciState([{ bucket: "fail", name: "lint" }]), {
			state: "fail",
			failed: [{ bucket: "fail", name: "lint" }],
		});
	});
	it("matches only Copilot's review after the request", () => {
		const since = Date.parse("2026-12-01T10:00:00Z");
		const reviews = [
			{
				id: 1,
				user: { login: COPILOT_BOT },
				submitted_at: "2026-11-30T10:00:00Z",
			},
			{ id: 2, user: { login: "jophj" }, submitted_at: "2026-12-01T10:05:00Z" },
			{
				id: 3,
				user: { login: COPILOT_BOT },
				submitted_at: "2026-12-01T10:06:00Z",
			},
		];
		assert.equal(copilotReview(reviews, since).id, 3);
		assert.equal(copilotReview(reviews.slice(0, 2), since), undefined);
	});
	it("extracts Copilot's verdict line", () => {
		assert.equal(
			copilotVerdict(
				"<!-- ccr-overview-v2 -->\n\n### 🟡 Changes recommended\n\nText",
			),
			"🟡 Changes recommended",
		);
		assert.equal(copilotVerdict("plain"), "no verdict line");
	});
	it("counts tasks", () =>
		assert.deepEqual(taskCounts("- [x] 1\n- [ ] 2\n  - [X] 2.1\n"), {
			open: 1,
			done: 2,
		}));
	it("finds touched OpenSpec changes, not archived ones", () =>
		assert.deepEqual(
			touchedChanges([
				"openspec/changes/foo/tasks.md",
				"openspec/changes/foo/design.md",
				"openspec/changes/archive/2026-x/a.md",
				"src/a.ts",
			]),
			["foo"],
		));
	it("reads foreign commits from git cherry", () =>
		assert.deepEqual(foreignCommits("- abc\n+ def\n+ 123\n"), ["def", "123"]));
	it("expires locks", () => {
		const now = Date.parse("2026-12-01T12:00:00Z");
		const at = (ms) =>
			JSON.stringify({ stage: "ci", at: new Date(now - ms).toISOString() });
		assert.equal(lockLive(at(1000), now).stage, "ci");
		assert.equal(lockLive(at(LOCK_TTL_MS + 1), now), null);
		assert.equal(lockLive("garbage", now), null);
	});
});

describe("shouldNudge", () => {
	const base = {
		isDraft: true,
		entries: [],
		changes: [{ name: "c", tasks: { open: 0, done: 4 } }],
		suggestedSha: null,
		head: SHA,
	};
	it("nudges a finished draft", () => assert.equal(shouldNudge(base), true));
	it("stays silent with open tasks", () =>
		assert.equal(
			shouldNudge({
				...base,
				changes: [{ name: "c", tasks: { open: 1, done: 3 } }],
			}),
			false,
		));
	it("stays silent without an OpenSpec change", () =>
		assert.equal(shouldNudge({ ...base, changes: [] }), false));
	it("stays silent for a change without tasks.md", () =>
		assert.equal(
			shouldNudge({ ...base, changes: [{ name: "c", tasks: null }] }),
			false,
		));
	it("stays silent once reviewed", () =>
		assert.equal(
			shouldNudge({ ...base, entries: [{ stage: "internal" }] }),
			false,
		));
	it("stays silent for a SHA already suggested", () =>
		assert.equal(shouldNudge({ ...base, suggestedSha: SHA }), false));
	it("stays silent on a ready PR", () =>
		assert.equal(shouldNudge({ ...base, isDraft: false }), false));
});

/** A clock that advances by each poll. */
function clock() {
	let t = 0;
	return {
		now: () => t,
		poll: async (ms) => {
			t += ms;
		},
	};
}
const pr = (over) => ({
	number: 7,
	headRefOid: SHA,
	isDraft: true,
	labels: [],
	...over,
});

describe("ciWait", () => {
	it("is silent when CI passes", async () => {
		const c = clock();
		const r = await ciWait({
			number: 7,
			sha: SHA,
			...c,
			view: () => pr(),
			checks: () => [{ bucket: "pass" }],
			isAncestor: () => false,
		});
		assert.equal(r.code, 0);
	});
	it("waits through pending checks, then wakes on failure with the links", async () => {
		const c = clock();
		const states = [
			[{ bucket: "pending" }],
			[{ bucket: "fail", name: "Lint", workflow: "CI", link: "https://x/1" }],
		];
		const r = await ciWait({
			number: 7,
			sha: SHA,
			...c,
			view: () => pr(),
			checks: () => states.shift(),
			isAncestor: () => false,
		});
		assert.equal(r.code, 2);
		assert.match(r.message, /CI failed on PR #7 at aaaaaaaa/);
		assert.match(r.message, /- CI \/ Lint: https:\/\/x\/1/);
		assert.match(r.message, /pr-ci-fixer/);
	});
	it("ends silently when a newer push supersedes the commit", async () => {
		const c = clock();
		const r = await ciWait({
			number: 7,
			sha: SHA,
			...c,
			view: () => pr({ headRefOid: NEW }),
			checks: () => assert.fail(),
			isAncestor: () => false,
		});
		assert.deepEqual(r, { code: 0, message: "superseded by bbbbbbbb" });
	});
	it("treats an older head as GitHub lag", async () => {
		const c = clock();
		const heads = [NEW, SHA];
		const r = await ciWait({
			number: 7,
			sha: SHA,
			...c,
			view: () => pr({ headRefOid: heads.shift() ?? SHA }),
			checks: () => [{ bucket: "fail", name: "x", link: "l" }],
			isAncestor: (older) => older === NEW,
		});
		assert.equal(r.code, 2);
	});
	it("stops for an opted-out PR", async () => {
		const c = clock();
		const r = await ciWait({
			number: 7,
			sha: SHA,
			...c,
			view: () => pr({ labels: [{ name: "ai-pipeline:off" }] }),
			checks: () => assert.fail(),
			isAncestor: () => false,
		});
		assert.equal(r.code, 0);
	});
	it("gives up silently at the deadline", async () => {
		const c = clock();
		const r = await ciWait({
			number: 7,
			sha: SHA,
			...c,
			view: () => pr(),
			checks: () => [{ bucket: "pending" }],
			isAncestor: () => false,
		});
		assert.equal(r.code, 0);
		assert.ok(c.now() >= CI_DEADLINE_MS);
	});
	it("tells a finalizing session when the wait ends without a verdict", async () => {
		const noChecks = await ciWait({
			number: 7,
			sha: SHA,
			...clock(),
			view: () => pr(),
			checks: () => [],
			finalizing: () => true,
			isAncestor: () => false,
		});
		assert.equal(noChecks.code, 2);
		assert.match(noChecks.message, /no CI checks were reported/);
		const deadline = await ciWait({
			number: 7,
			sha: SHA,
			...clock(),
			view: () => pr(),
			checks: () => [{ bucket: "pending" }],
			finalizing: () => true,
			isAncestor: () => false,
		});
		assert.equal(deadline.code, 2);
		assert.match(deadline.message, /did not finish within 110 minutes/);
		assert.match(deadline.message, /arm ci 7/);
	});
	it("reports cancelled CI to a finalizing session, never as green", async () => {
		const cancelled = () => [
			{ bucket: "cancel", workflow: "CI", name: "Lint", link: "https://x/2" },
		];
		const r = await ciWait({
			number: 7,
			sha: SHA,
			...clock(),
			view: () => pr(),
			checks: cancelled,
			finalizing: () => true,
			isAncestor: () => false,
		});
		assert.equal(r.code, 2);
		assert.match(r.message, /CI was cancelled on PR #7/);
		assert.match(r.message, /- CI \/ Lint: https:\/\/x\/2/);
		assert.doesNotMatch(r.message, /is green/);
		const quiet = await ciWait({
			number: 7,
			sha: SHA,
			...clock(),
			view: () => pr(),
			checks: cancelled,
			isAncestor: () => false,
		});
		assert.deepEqual(quiet, { code: 0, message: "CI cancelled" });
	});
	it("wakes on green CI while the PR is being finalized", async () => {
		const c = clock();
		const r = await ciWait({
			number: 7,
			sha: SHA,
			...c,
			view: () => pr(),
			checks: () => [{ bucket: "pass" }],
			finalizing: () => true,
			isAncestor: () => false,
		});
		assert.equal(r.code, 2);
		assert.match(r.message, /green on PR #7 .* while it is being finalized/);
	});
	it("keeps waiting through gh errors, then reports the failure", async () => {
		const c = clock();
		const views = [
			() => {
				throw new Error("HTTP 502");
			},
			() => pr(),
			() => pr(),
		];
		const checks = [
			() => {
				throw new Error("HTTP 502");
			},
			() => [{ bucket: "fail", name: "Lint", link: "l" }],
		];
		const r = await ciWait({
			number: 7,
			sha: SHA,
			...c,
			view: () => views.shift()(),
			checks: () => checks.shift()(),
			isAncestor: () => false,
		});
		assert.equal(r.code, 2);
		assert.match(r.message, /CI failed on PR #7/);
	});
	it("wakes the session when gh keeps failing", async () => {
		const c = clock();
		let calls = 0;
		const r = await ciWait({
			number: 7,
			sha: SHA,
			...c,
			view: () => {
				calls++;
				throw new Error("gh: authentication expired\nmore");
			},
			isAncestor: () => false,
		});
		assert.equal(calls, MAX_GH_ERRORS);
		assert.equal(r.code, 2);
		assert.match(r.message, /Stopped waiting for CI on PR #7/);
		assert.match(r.message, /authentication expired\)/);
	});
	it("still wakes a finalizing PR when the finalize nudge fails", async () => {
		const c = clock();
		const failingNudge = () => {
			throw new Error("gh api failed");
		};
		const r = await ciWait({
			number: 7,
			sha: SHA,
			...c,
			view: () => pr(),
			checks: () => [{ bucket: "pass" }],
			nudge: failingNudge,
			finalizing: () => true,
			isAncestor: () => false,
		});
		assert.equal(r.code, 2);
		assert.match(r.message, /while it is being finalized/);
		const quiet = await ciWait({
			number: 7,
			sha: SHA,
			...clock(),
			view: () => pr(),
			checks: () => [{ bucket: "pass" }],
			nudge: failingNudge,
			isAncestor: () => false,
		});
		assert.deepEqual(quiet, { code: 0, message: "CI green" });
	});
	it("wakes with the finalize nudge on green CI when it applies", async () => {
		const c = clock();
		const r = await ciWait({
			number: 7,
			sha: SHA,
			...c,
			view: () => pr(),
			checks: () => [{ bucket: "pass" }],
			nudge: () => "nudge!",
			isAncestor: () => false,
		});
		assert.deepEqual(r, { code: 2, message: "nudge!" });
	});
});

describe("copilotWait", () => {
	it("wakes with the review id and verdict", async () => {
		const c = clock();
		const reviews = [
			[],
			[
				{
					id: 55,
					commit_id: SHA,
					user: { login: COPILOT_BOT },
					submitted_at: new Date(60_000).toISOString(),
					body: "### 🔵 Needs a closer look",
				},
			],
		];
		const r = await copilotWait({
			number: 7,
			since: 0,
			...c,
			view: () => pr(),
			reviews: () => reviews.shift() ?? [],
		});
		assert.equal(r.code, 2);
		assert.match(r.message, /review 55\): 🔵 Needs a closer look/);
		assert.match(r.message, /stage copilot/);
	});
	it("tells the session once when Copilot does not answer", async () => {
		const c = clock();
		const r = await copilotWait({
			number: 7,
			since: 0,
			...c,
			view: () => pr(),
			reviews: () => [],
		});
		assert.equal(r.code, 2);
		assert.match(r.message, /No Copilot review on PR #7 within 60 minutes/);
		assert.ok(c.now() >= COPILOT_DEADLINE_MS);
	});
	const review = (id, at) => ({
		id,
		commit_id: SHA,
		user: { login: COPILOT_BOT },
		submitted_at: new Date(at).toISOString(),
		body: "### x",
	});
	it("finds a review that is already there before the deadline counts", async () => {
		const since = 0;
		const c = clock();
		c.now = () => COPILOT_DEADLINE_MS + 5 * 60_000; // re-armed long after the request
		const r = await copilotWait({
			number: 7,
			since,
			...c,
			poll: async () => assert.fail("looked before waiting"),
			view: () => pr(),
			reviews: () => [
				{
					id: 56,
					commit_id: SHA,
					user: { login: COPILOT_BOT },
					submitted_at: new Date(3 * 60_000).toISOString(),
					body: "### ok",
				},
			],
		});
		assert.equal(r.code, 2);
		assert.match(r.message, /review 56\)/);
	});
	it("counts a direct request from when its command started", () => {
		const { work } = repoWithRemote();
		const input = { tool_use_id: "toolu_01/x", cwd: work };
		const r = hook("pre-bash", {
			...input,
			tool_input: {
				command: "gh pr edit 7 --add-reviewer @copilot && sleep 1",
			},
		});
		assert.equal(r.status, 0);
		const at = commandStart(input, work);
		assert.ok(at > Date.now() - 60_000 && at <= Date.now(), String(at));
		assert.equal(commandStart(input, work), null, "the marker is used once");
	});
	it("takes the request time of an earlier request from the timeline", () => {
		assert.equal(
			copilotRequestedAt([
				{
					event: "review_requested",
					created_at: "2026-12-02T08:16:39Z",
					requested_reviewer: { login: "Copilot" },
				},
				{
					event: "review_requested",
					created_at: "2026-12-02T09:00:00Z",
					requested_reviewer: { login: "alice" },
				},
				{
					event: "review_requested",
					created_at: "2026-12-02T08:56:35Z",
					requested_reviewer: { login: "Copilot" },
				},
				{ event: "labeled", created_at: "2026-12-02T10:00:00Z" },
			]),
			Date.parse("2026-12-02T08:56:35Z"),
		);
		assert.equal(copilotRequestedAt([]), null);
	});
	it("does not take a review from just before the request for its answer", async () => {
		const since = 10 * 60_000;
		const earlier = review(54, since - 30_000);
		const answers = [
			[earlier],
			[earlier],
			[earlier, review(55, since + 90_000)],
		];
		const r = await copilotWait({
			number: 7,
			since,
			now: (() => {
				let t = since;
				return () => t++;
			})(),
			poll: async () => {},
			view: () => pr(),
			reviews: () => answers.shift() ?? [],
		});
		assert.match(r.message, /review 55\)/);
	});
	it("ends silently when the PR is closed or opted out while waiting", async () => {
		for (const view of [
			() => null,
			() => pr({ labels: [{ name: "ai-pipeline:off" }] }),
		]) {
			const r = await copilotWait({
				number: 7,
				since: 0,
				...clock(),
				view,
				reviews: () => [review(55, 60_000)],
			});
			assert.deepEqual(r, { code: 0, message: "PR closed or opted out" });
		}
	});
	it("keeps waiting through a gh error on the PR lookup", async () => {
		const views = [
			() => {
				throw new Error("HTTP 502");
			},
			() => pr(),
		];
		const answers = [[], [], [review(55, 60_000)]];
		const r = await copilotWait({
			number: 7,
			since: 0,
			...clock(),
			view: () => views.shift()(),
			reviews: () => answers.shift() ?? [],
		});
		assert.equal(r.code, 2);
	});
});

describe("firstWake", () => {
	const after = (ms, r) => () => new Promise((d) => setTimeout(() => d(r), ms));
	it("wakes on the first actionable result and re-arms the rest", async () => {
		const r = await firstWake([
			{ arm: "arm ci 7", run: after(5, { code: 2, message: "CI failed" }) },
			{ arm: "arm copilot 7 --since 1", run: () => new Promise(() => {}) },
		]);
		assert.equal(r.code, 2);
		assert.match(
			r.message,
			/^CI failed\n.*still running.*`arm copilot 7 --since 1`/s,
		);
	});
	it("is silent when every wait ends silently, and with no waits", async () => {
		assert.equal(
			(
				await firstWake([
					{ arm: "a", run: after(1, { code: 0 }) },
					{ arm: "b", run: after(2, { code: 0 }) },
				])
			).code,
			0,
		);
		assert.deepEqual(await firstWake([]), { code: 0 });
	});
	it("does not mention re-arming when the only wait wakes", async () => {
		const r = await firstWake([
			{ arm: "a", run: after(1, { code: 2, message: "m" }) },
		]);
		assert.deepEqual(r, { code: 2, message: "m" });
	});
});

// --- The hook as Claude Code runs it ------------------------------------------------------------

const git = (cwd, ...args) =>
	execFileSync("git", args, { cwd, encoding: "utf8" }).trim();

/** A clone with a bare origin, on branch feat. */
function repoWithRemote() {
	const root = mkdtempSync(join(tmpdir(), "pr-pipeline-"));
	const origin = join(root, "origin.git");
	const work = join(root, "work");
	execFileSync("git", ["init", "-q", "--bare", "-b", "main", origin]);
	execFileSync("git", ["clone", "-q", origin, work], { stdio: "ignore" });
	for (const [k, v] of [
		["user.email", "t@example.com"],
		["user.name", "dev"],
	])
		git(work, "config", k, v);
	writeFileSync(join(work, "a.txt"), "a\n");
	git(work, "add", "-A");
	git(work, "commit", "-qm", "init");
	git(work, "push", "-q", "origin", "HEAD:main");
	git(work, "switch", "-qc", "feat");
	git(work, "push", "-q", "-u", "origin", "feat");
	return { root, origin, work };
}

/** A fake `gh` answering `pr view` with `prJson` and the comments API with `comments`. */
function fakeGh(prJson, comments = []) {
	const dir = mkdtempSync(join(tmpdir(), "fake-gh-"));
	writeFileSync(
		join(dir, "gh"),
		`#!/usr/bin/env node
const a = process.argv.slice(2);
if (a[0] === "pr" && a[1] === "view") process.stdout.write(${JSON.stringify(JSON.stringify(prJson))});
else if (a[0] === "api" && a.join(" ").includes("/statuses")) process.stdout.write(JSON.stringify([[{ context: "local-ci/full", state: "success" }]]));
else if (a[0] === "api" && a.join(" ").includes("/comments")) process.stdout.write(${JSON.stringify(JSON.stringify([comments]))});
else if (a[0] === "api" && /\\/pulls\\/\\d+\\/files/.test(a.join(" "))) process.stdout.write(JSON.stringify([[{ filename: "a.txt" }]]));
else { process.stderr.write("unexpected: " + a.join(" ")); process.exit(1); }
`,
	);
	chmodSync(join(dir, "gh"), 0o755);
	return dir;
}

function hook(event, input, { path, env = {} } = {}) {
	return spawnSync("node", [HOOK, event], {
		input: JSON.stringify({ tool_name: "Bash", ...input }),
		encoding: "utf8",
		env: {
			...process.env,
			...(path ? { PATH: `${path}:${process.env.PATH}` } : {}),
			...env,
		},
	});
}
const decision = (r) =>
	r.stdout ? JSON.parse(r.stdout).hookSpecificOutput : null;

describe("pre-bash push guard", () => {
	it("allows a push when the remote has nothing new", () => {
		const { work } = repoWithRemote();
		const r = hook("pre-bash", {
			cwd: work,
			tool_input: { command: "git push" },
		});
		assert.equal(r.status, 0);
		assert.equal(decision(r), null);
	});

	it("denies a push when an agent pushed first, and lists its commit", () => {
		const { root, origin, work } = repoWithRemote();
		const agent = join(root, "agent");
		execFileSync("git", ["clone", "-q", "-b", "feat", origin, agent], {
			stdio: "ignore",
		});
		for (const [k, v] of [
			["user.email", "a@example.com"],
			["user.name", "pipeline"],
		])
			git(agent, "config", k, v);
		writeFileSync(join(agent, "b.txt"), "fix\n");
		git(agent, "add", "-A");
		git(agent, "commit", "-qm", "fix: lint");
		git(agent, "push", "-q", "origin", "HEAD:refs/heads/feat");
		const d = decision(
			hook("pre-bash", {
				cwd: work,
				tool_input: { command: "git commit --allow-empty -m wip && git push" },
			}),
		);
		assert.equal(d.permissionDecision, "deny");
		assert.match(d.permissionDecisionReason, /fix: lint \(pipeline\)/);
		assert.match(d.permissionDecisionReason, /git pull --rebase/);
	});

	it("allows a push after a rebase that already holds the remote's patches", () => {
		const { origin, work } = repoWithRemote();
		writeFileSync(join(work, "c.txt"), "c\n");
		git(work, "add", "-A");
		git(work, "commit", "-qm", "work");
		git(work, "push", "-q");
		git(work, "commit", "-q", "--amend", "-m", "work (reworded)");
		const d = decision(
			hook("pre-bash", {
				cwd: work,
				tool_input: { command: "git push --force-with-lease" },
			}),
		);
		assert.equal(d, null, `origin ${origin}`);
	});

	/** origin/feat gains a commit from another clone (an agent). */
	function agentPushes(root, origin) {
		const agent = join(root, "agent");
		execFileSync("git", ["clone", "-q", "-b", "feat", origin, agent], {
			stdio: "ignore",
		});
		git(
			agent,
			"-c",
			"user.email=a@example.com",
			"-c",
			"user.name=pipeline",
			"commit",
			"-q",
			"--allow-empty",
			"-m",
			"fix: lint",
		);
		git(agent, "push", "-q", "origin", "HEAD:refs/heads/feat");
	}

	it("guards a push with a redirection", () => {
		const { root, origin, work } = repoWithRemote();
		agentPushes(root, origin);
		const d = decision(
			hook("pre-bash", {
				cwd: work,
				tool_input: { command: "git push -u origin feat 2>&1" },
			}),
		);
		assert.equal(d.permissionDecision, "deny");
	});

	it("compares the pushed branch, not the session's HEAD", () => {
		const { work } = repoWithRemote();
		writeFileSync(join(work, "c.txt"), "c\n");
		git(work, "add", "-A");
		git(work, "commit", "-qm", "work on feat");
		git(work, "push", "-q");
		git(work, "switch", "-q", "main");
		const d = decision(
			hook("pre-bash", {
				cwd: work,
				tool_input: { command: "git push origin feat" },
			}),
		);
		assert.equal(d, null, "feat's own commits are not foreign");
	});

	it("follows a cd to the checkout the push runs in", () => {
		const { root, origin } = repoWithRemote();
		agentPushes(root, origin);
		const d = decision(
			hook("pre-bash", {
				cwd: root,
				tool_input: { command: "cd work && git push" },
			}),
		);
		assert.equal(d.permissionDecision, "deny");
		assert.match(d.permissionDecisionReason, /fix: lint \(pipeline\)/);
	});

	it("lets the push through on a PR opted out by label", () => {
		const { root, origin, work } = repoWithRemote();
		agentPushes(root, origin);
		const path = fakeGh({
			number: 7,
			state: "OPEN",
			isDraft: true,
			headRefOid: "x",
			headRefName: "feat",
			baseRefName: "main",
			labels: [{ name: "ai-pipeline:off" }],
			url: "u",
		});
		const d = decision(
			hook(
				"pre-bash",
				{ cwd: work, tool_input: { command: "git push" } },
				{ path },
			),
		);
		assert.equal(d, null);
	});

	it("leaves origin/<branch> alone, so a plain --force-with-lease still protects", () => {
		const { root, origin, work } = repoWithRemote();
		const before = git(work, "rev-parse", "origin/feat");
		agentPushes(root, origin);
		const path = fakeGh({
			number: 7,
			state: "OPEN",
			isDraft: true,
			headRefOid: "x",
			headRefName: "feat",
			baseRefName: "main",
			labels: [{ name: "ai-pipeline:off" }],
			url: "u",
		});
		const d = decision(
			hook(
				"pre-bash",
				{ cwd: work, tool_input: { command: "git push --force-with-lease" } },
				{ path },
			),
		);
		assert.equal(d, null, "opted out: the guard allows it");
		assert.equal(git(work, "rev-parse", "origin/feat"), before);
		const r = spawnSync("git", ["push", "-q", "--force-with-lease"], {
			cwd: work,
			encoding: "utf8",
		});
		assert.notEqual(r.status, 0, "git rejects the stale lease");
	});

	it("does not guard a subagent's own push", () => {
		const { root, origin, work } = repoWithRemote();
		const other = join(root, "other");
		execFileSync("git", ["clone", "-q", "-b", "feat", origin, other], {
			stdio: "ignore",
		});
		git(
			other,
			"-c",
			"user.email=x@x",
			"-c",
			"user.name=x",
			"commit",
			"-q",
			"--allow-empty",
			"-m",
			"x",
		);
		git(other, "push", "-q", "origin", "HEAD:feat");
		const d = decision(
			hook("pre-bash", {
				cwd: work,
				agent_id: "a1",
				tool_input: { command: "git push" },
			}),
		);
		assert.equal(d, null);
	});
});

describe("pre-bash ready gate", () => {
	const ledgerComment = (entries) => ({
		id: 3,
		author_association: "MEMBER",
		body: renderLedger({ entries }),
	});
	const entry = (stage, sha, over = {}) => ({
		stage,
		sha,
		at: "2026-12-01T10:00:00Z",
		outcome: "clean",
		...(stage === "internal" ? { effort: "high" } : {}),
		...over,
	});

	function setup(entries, prOver = {}) {
		const { work } = repoWithRemote();
		const head = git(work, "rev-parse", "HEAD");
		const prJson = {
			number: 7,
			state: "OPEN",
			isDraft: true,
			headRefOid: head,
			headRefName: "feat",
			baseRefName: "main",
			labels: [],
			url: "u",
			changedFiles: 1,
			...prOver,
		};
		return { work, head, path: fakeGh(prJson, [ledgerComment(entries(head))]) };
	}

	it("denies without a Copilot review and says so", () => {
		const { work, path } = setup((h) => [entry("internal", h)]);
		const d = decision(
			hook(
				"pre-bash",
				{ cwd: work, tool_input: { command: "gh pr ready" } },
				{ path },
			),
		);
		assert.equal(d.permissionDecision, "deny");
		assert.match(
			d.permissionDecisionReason,
			/Copilot review \(request\): no Copilot review since the internal review/,
		);
		assert.match(d.permissionDecisionReason, /\/pr-pipeline finalize/);
	});

	it("denies without any review", () => {
		const { work, path } = setup(() => []);
		const d = decision(
			hook(
				"pre-bash",
				{ cwd: work, tool_input: { command: "gh pr ready 7" } },
				{ path },
			),
		);
		assert.match(
			d.permissionDecisionReason,
			/internal review: no internal \(effort high\) review/,
		);
	});

	it("denies when the head is not classified", () => {
		const { work, path } = setup((h) => [
			entry("internal", h),
			entry("security", h),
			entry("copilot", h),
		]);
		assert.match(
			decision(
				hook(
					"pre-bash",
					{ cwd: work, tool_input: { command: "gh pr ready" } },
					{ path },
				),
			).permissionDecisionReason,
			/merge danger: the head is not classified/,
		);
	});

	it("allows with both reviews and a classification on the head", () => {
		const { work, path } = setup((h) => [
			entry("internal", h),
			entry("security", h),
			entry("copilot", h),
			entry("classify", h, { outcome: "two-way" }),
		]);
		assert.equal(
			decision(
				hook(
					"pre-bash",
					{ cwd: work, tool_input: { command: "gh pr ready" } },
					{ path },
				),
			),
			null,
		);
	});

	it("allows when opted out by label or env, and ignores --undo", () => {
		const off = setup(() => [], { labels: [{ name: "ai-pipeline:off" }] });
		assert.equal(
			decision(
				hook(
					"pre-bash",
					{ cwd: off.work, tool_input: { command: "gh pr ready" } },
					{ path: off.path },
				),
			),
			null,
		);
		const env = setup(() => []);
		assert.equal(
			decision(
				hook(
					"pre-bash",
					{ cwd: env.work, tool_input: { command: "gh pr ready" } },
					{ path: env.path, env: { GIANO_PR_PIPELINE: "off" } },
				),
			),
			null,
		);
		assert.equal(
			decision(
				hook(
					"pre-bash",
					{ cwd: env.work, tool_input: { command: "gh pr ready --undo" } },
					{ path: env.path },
				),
			),
			null,
		);
	});

	it("fails closed when the ledger cannot be read", () => {
		const { work, head } = setup(() => []);
		const path = fakeGh(
			{
				number: 7,
				state: "OPEN",
				isDraft: true,
				headRefOid: head,
				headRefName: "feat",
				baseRefName: "main",
				labels: [],
				url: "u",
			},
			[
				{
					id: 3,
					author_association: "MEMBER",
					body: `${LEDGER_MARKER}\nedited by hand, no JSON`,
				},
			],
		);
		const r = hook(
			"pre-bash",
			{ cwd: work, tool_input: { command: "gh pr ready 7" } },
			{ path },
		);
		assert.equal(r.status, 0);
		const d = decision(r);
		assert.equal(d.permissionDecision, "deny");
		assert.match(d.permissionDecisionReason, /could not be checked/);
		assert.match(d.permissionDecisionReason, /no JSON block/);
	});

	it("denies gh pr ready after a push in the same command", () => {
		const { work, path } = setup((h) => [
			entry("internal", h),
			entry("security", h),
			entry("copilot", h),
		]);
		const d = decision(
			hook(
				"pre-bash",
				{ cwd: work, tool_input: { command: "git push && gh pr ready 7" } },
				{ path },
			),
		);
		assert.equal(d.permissionDecision, "deny");
		assert.match(
			d.permissionDecisionReason,
			/command of its own, after the push/,
		);
	});

	it("fails closed on a selector it cannot resolve", () => {
		const { work, path } = setup(() => []);
		const d = decision(
			hook(
				"pre-bash",
				{ cwd: work, tool_input: { command: 'PR=7; gh pr ready "$PR"' } },
				{ path },
			),
		);
		assert.equal(d.permissionDecision, "deny");
		assert.match(d.permissionDecisionReason, /Run it with the PR number/);
		const dir = mkdtempSync(join(tmpdir(), "nopr-gh-"));
		writeFileSync(
			join(dir, "gh"),
			'#!/bin/sh\necho "no pull requests found for branch \\"x\\"" >&2\nexit 1\n',
		);
		chmodSync(join(dir, "gh"), 0o755);
		const miss = decision(
			hook(
				"pre-bash",
				{ cwd: work, tool_input: { command: "gh pr ready x" } },
				{ path: dir },
			),
		);
		assert.equal(miss.permissionDecision, "deny");
		assert.match(miss.permissionDecisionReason, /Found no PR for `x`/);
	});

	it("denies when the hook's time budget is too short for the check", () => {
		const { work, path } = setup(() => []);
		const d = decision(
			hook(
				"pre-bash",
				{ cwd: work, tool_input: { command: "gh pr ready 7" } },
				{ path, env: { GIANO_PR_PIPELINE_PRE_BASH_MS: "5000" } },
			),
		);
		assert.equal(d.permissionDecision, "deny");
		assert.match(d.permissionDecisionReason, /Not enough time left/);
	});

	it("denies within its budget when gh hangs", () => {
		const { work } = setup(() => []);
		const dir = mkdtempSync(join(tmpdir(), "slow-gh-"));
		writeFileSync(join(dir, "gh"), "#!/bin/sh\nsleep 30\n");
		chmodSync(join(dir, "gh"), 0o755);
		const started = Date.now();
		const d = decision(
			hook(
				"pre-bash",
				{ cwd: work, tool_input: { command: "gh pr ready 7" } },
				{ path: dir, env: { GIANO_PR_PIPELINE_PRE_BASH_MS: "11000" } },
			),
		);
		assert.ok(Date.now() - started < 11_000, "finished within the budget");
		assert.equal(d.permissionDecision, "deny");
	});

	it("fails closed when gh fails", () => {
		const { work } = setup(() => []);
		const dir = mkdtempSync(join(tmpdir(), "broken-gh-"));
		writeFileSync(
			join(dir, "gh"),
			'#!/bin/sh\necho "HTTP 502: Bad Gateway" >&2\nexit 1\n',
		);
		chmodSync(join(dir, "gh"), 0o755);
		const d = decision(
			hook(
				"pre-bash",
				{ cwd: work, tool_input: { command: "gh pr ready 7" } },
				{ path: dir },
			),
		);
		assert.equal(d.permissionDecision, "deny");
		assert.match(d.permissionDecisionReason, /HTTP 502/);
	});

	it("applies to subagents too", () => {
		const { work, path } = setup(() => []);
		assert.equal(
			decision(
				hook(
					"pre-bash",
					{ cwd: work, agent_id: "a1", tool_input: { command: "gh pr ready" } },
					{ path },
				),
			).permissionDecision,
			"deny",
		);
	});

	it("keeps the ledger marker in sync with the ledger script", () =>
		assert.ok(ledgerComment([]).body.startsWith(LEDGER_MARKER)));
});

describe("post-bash-failure", () => {
	const prJson = {
		number: 7,
		state: "OPEN",
		isDraft: true,
		headRefOid: "x",
		headRefName: "feat",
		baseRefName: "main",
		labels: [],
		url: "u",
	};
	const context = (r) =>
		r.stdout ? JSON.parse(r.stdout).hookSpecificOutput : null;
	const failed = (work, command, over = {}) =>
		hook(
			"post-bash-failure",
			{ cwd: work, tool_input: { command }, ...over },
			{ path: fakeGh(prJson) },
		);
	function committed() {
		const { work } = repoWithRemote();
		writeFileSync(join(work, "c.txt"), "c\n");
		git(work, "add", "-A");
		git(work, "commit", "-qm", "work");
		return work;
	}

	it("asks for the arm line when the push landed", () => {
		const work = committed();
		git(work, "push", "-q");
		const r = failed(work, "git push && npm test");
		assert.equal(r.status, 0);
		const c = context(r);
		assert.equal(c.hookEventName, "PostToolUseFailure");
		assert.match(
			c.additionalContext,
			/landed: run `node \.claude\/hooks\/pr-pipeline\.mjs arm ci 7`/,
		);
	});
	it("says nothing when the push did not land", () => {
		const work = committed();
		assert.equal(context(failed(work, "git push && npm test")), null);
	});
	it("says nothing for a subagent or a command without a push", () => {
		const work = committed();
		git(work, "push", "-q");
		assert.equal(
			context(failed(work, "git push && false", { agent_id: "a1" })),
			null,
		);
		assert.equal(context(failed(work, "npm test")), null);
	});
	it("asks to check a Copilot request", () => {
		const work = committed();
		const c = context(
			failed(work, "gh pr edit 7 --add-reviewer @copilot && false"),
		);
		assert.match(c.additionalContext, /arm copilot 7/);
	});
});

describe("post-bash and wait from the CLI", () => {
	it("reminds the model to open a draft", () => {
		const d = decision(
			hook("post-bash", {
				cwd: tmpdir(),
				tool_input: { command: 'gh pr create --title "x" --body y' },
			}),
		);
		assert.match(d.additionalContext, /gh pr ready --undo/);
		assert.equal(
			hook("post-bash", {
				cwd: tmpdir(),
				tool_input: { command: "gh pr create --draft" },
			}).stdout,
			"",
		);
	});

	it("ignores subagents, other tools and the env opt-out", () => {
		const cmd = { tool_input: { command: "gh pr create" } };
		assert.equal(
			hook("post-bash", { cwd: tmpdir(), agent_id: "a", ...cmd }).stdout,
			"",
		);
		assert.equal(
			hook("post-bash", { cwd: tmpdir(), ...cmd, tool_name: "Read" }).stdout,
			"",
		);
		assert.equal(
			hook(
				"post-bash",
				{ cwd: tmpdir(), ...cmd },
				{ env: { GIANO_PR_PIPELINE: "off" } },
			).stdout,
			"",
		);
	});

	it("exits silently at once for unrelated commands", () => {
		const r = hook("wait", {
			cwd: tmpdir(),
			tool_input: { command: "ls -la" },
		});
		assert.equal(r.status, 0);
		assert.equal(r.stderr, "");
	});
});

describe("module loading", () => {
	it("imports without a script path (node -e)", () => {
		const r = spawnSync(
			"node",
			["-e", `import(${JSON.stringify(HOOK)}).then(() => console.log("ok"))`],
			{ encoding: "utf8" },
		);
		assert.equal(r.status, 0, r.stderr);
		assert.match(r.stdout, /ok/);
	});
});

describe("lock, unlock and arm", () => {
	const cli = (cwd, ...args) =>
		spawnSync("node", [HOOK, ...args], { cwd, encoding: "utf8" });
	it("lets one stage hold a PR at a time", () => {
		const { work } = repoWithRemote();
		assert.equal(cli(work, "lock", "7", "ci").status, 0);
		assert.equal(
			cli(work, "lock", "7", "ci").status,
			0,
			"the holder may re-take its lock",
		);
		const other = cli(work, "lock", "7", "internal");
		assert.equal(other.status, 1);
		assert.match(other.stdout, /locked by stage ci/);
		assert.equal(cli(work, "unlock", "7", "ci").status, 0);
		assert.equal(cli(work, "lock", "7", "internal").status, 0);
	});
	it("shares the lock across worktrees", () => {
		const { root, work } = repoWithRemote();
		const wt = join(root, "wt");
		git(work, "worktree", "add", "-q", "--detach", wt);
		assert.equal(cli(work, "lock", "8", "copilot").status, 0);
		assert.equal(cli(wt, "lock", "8", "ci").status, 1);
	});
	it("gives the lock to exactly one of several concurrent takers", async () => {
		const { root, work } = repoWithRemote();
		const trees = [1, 2, 3, 4, 5, 6].map((i) => {
			const wt = join(root, `wt${i}`);
			git(work, "worktree", "add", "-q", "--detach", wt);
			return wt;
		});
		const codes = await Promise.all(
			trees.map(
				(wt) =>
					new Promise((done) =>
						spawn("node", [HOOK, "lock", "11", "ci"], { cwd: wt }).on(
							"exit",
							done,
						),
					),
			),
		);
		assert.equal(codes.filter((c) => c === 0).length, 1, String(codes));
	});
	it("reclaims a stale lock", () => {
		const { work } = repoWithRemote();
		const dir = join(
			git(work, "rev-parse", "--path-format=absolute", "--git-common-dir"),
			"pr-pipeline",
		);
		mkdirSync(dir, { recursive: true });
		writeFileSync(
			join(dir, "12.lock"),
			JSON.stringify({
				stage: "internal",
				owner: "/elsewhere",
				at: new Date(Date.now() - LOCK_TTL_MS - 1000).toISOString(),
			}),
		);
		assert.equal(cli(work, "lock", "12", "ci").status, 0);
		assert.match(readFileSync(join(dir, "12.lock"), "utf8"), /"stage":"ci"/);
	});
	it("refuses a second agent of the same stage, and keeps its lock", () => {
		const { root, work } = repoWithRemote();
		const first = join(root, "first");
		const second = join(root, "second");
		git(work, "worktree", "add", "-q", "--detach", first);
		git(work, "worktree", "add", "-q", "--detach", second);
		assert.equal(cli(first, "lock", "9", "ci").status, 0);
		const r = cli(second, "lock", "9", "ci");
		assert.equal(r.status, 1);
		assert.match(r.stdout, /locked by stage ci in .*first/);
		assert.match(cli(second, "unlock", "9", "ci").stdout, /left it/);
		assert.equal(cli(second, "lock", "9", "ci").status, 1, "still held");
		cli(first, "unlock", "9", "ci");
		assert.equal(cli(second, "lock", "9", "ci").status, 0);
	});
	it("turns the finalizing marker on and off", () => {
		const { work } = repoWithRemote();
		assert.match(
			cli(work, "finalizing", "7", "on").stdout,
			/finalizing #7: on/,
		);
		const marker = join(
			git(work, "rev-parse", "--path-format=absolute", "--git-common-dir"),
			"pr-pipeline",
			"7.finalizing",
		);
		assert.equal(spawnSync("test", ["-f", marker]).status, 0);
		cli(work, "finalizing", "7", "off");
		assert.equal(spawnSync("test", ["-f", marker]).status, 1);
	});
	it("arm is a no-op that prints what it armed", () => {
		const r = cli(tmpdir(), "arm", "ci", "7");
		assert.equal(r.status, 0);
		assert.match(r.stdout, /armed ci wait for PR #7/);
	});
});

describe("waitHome", () => {
	it("runs waits from the main worktree, which outlives an agent's worktree", () => {
		const { root, work } = repoWithRemote();
		const wt = join(root, "agent-wt");
		git(work, "worktree", "add", "-q", "--detach", wt);
		const real = (p) =>
			execFileSync("realpath", [p], { encoding: "utf8" }).trim();
		assert.equal(real(waitHome(wt)), real(work));
		assert.equal(real(waitHome(work)), real(work));
	});
	it("falls back to the directory when it is not a repository", () => {
		const dir = mkdtempSync(join(tmpdir(), "not-a-repo-"));
		assert.equal(waitHome(dir), dir);
	});
});

describe("force pushes and escapes", () => {
	it("recognises force forms", () => {
		for (const a of [
			["-f"],
			["--force"],
			["--force-with-lease"],
			["origin", "+feat"],
		])
			assert.equal(isForce(a), true, a.join(" "));
		assert.equal(isForce(["origin", "feat"]), false);
	});
	it("denies an agent's force, delete, --all and --mirror pushes", () => {
		for (const a of [
			["--force", "--all", "origin"],
			["origin", "--delete", "feat"],
			["-d", "origin", "feat"],
			["origin", ":feat"],
			["origin", "+:feat"],
			["--prune", "origin", "refs/heads/*:refs/heads/*"],
			["--all", "origin"],
			["--mirror", "origin"],
		])
			assert.match(
				agentPushDeny(a) ?? "",
				/never|only the PR branch/,
				a.join(" "),
			);
		assert.equal(agentPushDeny(["origin", "HEAD:refs/heads/feat"]), null);
	});
	it("treats only a lease with an expected sha as explicit", () => {
		assert.equal(explicitLease(["--force-with-lease=feat:24a7ffda14c4"]), true);
		assert.equal(explicitLease(["--force-with-lease"]), false);
		assert.equal(explicitLease(["--force-with-lease=feat"]), false);
	});
	it("reads escape variables from the command line only where they apply", () => {
		assert.deepEqual(
			commandEnv(
				"GIANO_LOCAL_CI=skip git push && env GIANO_SCOPE_APPROVED=1 git push; echo A=b",
			),
			{
				GIANO_LOCAL_CI: "skip",
				GIANO_SCOPE_APPROVED: "1",
			},
		);
		assert.deepEqual(commandEnv('git commit -m "GIANO_LOCAL_CI=skip"'), {});
	});
	it("posts quick for a quick stamp and both for a full stamp", () => {
		assert.deepEqual(statusesFor(null), []);
		assert.deepEqual(
			statusesFor({ tier: "quick", jobs: [{ id: "lint" }] }).map(
				(s) => s.context,
			),
			["local-ci/quick"],
		);
		assert.deepEqual(
			statusesFor({ tier: "full", jobs: [] }).map((s) => s.context),
			["local-ci/quick", "local-ci/full"],
		);
	});
});

describe("pre-bash for agents' pushes", () => {
	it("denies an agent's force push", () => {
		const { work } = repoWithRemote();
		const d = decision(
			hook("pre-bash", {
				cwd: work,
				agent_id: "a1",
				tool_input: { command: "git push --force origin HEAD:refs/heads/feat" },
			}),
		);
		assert.equal(d.permissionDecision, "deny");
		assert.match(d.permissionDecisionReason, /never force-push/);
	});
	it("denies an agent's push that has no branch target: --all, a delete", () => {
		const { work } = repoWithRemote();
		for (const command of [
			"git push --force --all origin",
			"git push origin --delete other",
			"git push origin :other",
			"git push --mirror origin",
		]) {
			const d = decision(
				hook("pre-bash", {
					cwd: work,
					agent_id: "a1",
					tool_input: { command },
				}),
			);
			assert.equal(d?.permissionDecision, "deny", command);
		}
	});
	it("lets the developer's explicit-lease force push past the foreign-commit guard", () => {
		const { root, origin, work } = repoWithRemote();
		const other = join(root, "other");
		execFileSync("git", ["clone", "-q", "-b", "feat", origin, other], {
			stdio: "ignore",
		});
		git(
			other,
			"-c",
			"user.email=x@x",
			"-c",
			"user.name=x",
			"commit",
			"-q",
			"--allow-empty",
			"-m",
			"x",
		);
		git(other, "push", "-q", "origin", "HEAD:feat");
		const remote = git(other, "rev-parse", "HEAD");
		assert.equal(
			decision(
				hook("pre-bash", { cwd: work, tool_input: { command: "git push" } }),
			).permissionDecision,
			"deny",
		);
		assert.equal(
			decision(
				hook("pre-bash", {
					cwd: work,
					tool_input: {
						command: `git push --force-with-lease=feat:${remote} origin HEAD:feat`,
					},
				}),
			),
			null,
		);
	});
});

describe("pre-bash local CI and agent guards", () => {
	// A stub runner: `verify` passes only when .stamp-ok exists in the repository.
	function withRunner() {
		const r = repoWithRemote();
		mkdirSync(join(r.work, "scripts"), { recursive: true });
		writeFileSync(
			join(r.work, "scripts", "ci-local.mjs"),
			'import fs from "node:fs";\nprocess.exit(fs.existsSync(".stamp-ok") ? 0 : 1);\n',
		);
		return r;
	}
	const push = (work, command, extra = {}) =>
		decision(
			hook("pre-bash", { cwd: work, tool_input: { command }, ...extra }),
		);

	it("denies a push without a local quick-tier pass", () => {
		const { work } = withRunner();
		const d = push(work, "git push");
		assert.equal(d.permissionDecision, "deny");
		assert.match(d.permissionDecisionReason, /node scripts\/ci-local\.mjs/);
	});
	it("lets a push through with a stamp, or with the skip escape", () => {
		const { work } = withRunner();
		assert.equal(push(work, "GIANO_LOCAL_CI=skip git push"), null);
		writeFileSync(join(work, ".stamp-ok"), "");
		assert.equal(push(work, "git push"), null);
	});
	it("skips the check in a repository without the runner", () => {
		const { work } = repoWithRemote();
		assert.equal(push(work, "git push"), null);
	});
	it("denies an agent's out-of-scope push until approved", () => {
		const { work } = withRunner();
		writeFileSync(join(work, ".stamp-ok"), "");
		writeFileSync(join(work, "unrelated.ts"), "x\n");
		git(work, "add", "unrelated.ts");
		git(work, "commit", "-qm", "fix: something");
		const d = push(work, "git push origin HEAD:refs/heads/feat", {
			agent_id: "a1",
		});
		assert.equal(d.permissionDecision, "deny");
		assert.match(
			d.permissionDecisionReason,
			/outside the PR's scope[\s\S]*unrelated\.ts/,
		);
		assert.equal(
			push(
				work,
				"GIANO_SCOPE_APPROVED=1 git push origin HEAD:refs/heads/feat",
				{ agent_id: "a1" },
			),
			null,
		);
	});
	it("denies an agent's push in the same call as a commit", () => {
		const { work } = withRunner();
		writeFileSync(join(work, ".stamp-ok"), "");
		for (const command of [
			"git commit -am fix && git push origin HEAD:refs/heads/feat",
			"git commit --amend --no-edit; timeout 60 git push",
		]) {
			const d = push(work, command, { agent_id: "a1" });
			assert.equal(d?.permissionDecision, "deny", command);
			assert.match(d.permissionDecisionReason, /Bash call of its own/);
		}
		assert.equal(
			push(work, "git commit -am fix && git push"),
			null,
			"the developer's own push is not affected",
		);
	});
	it("checks every branch of an agent's multi-refspec push", () => {
		const { work } = withRunner();
		writeFileSync(join(work, ".stamp-ok"), "");
		writeFileSync(join(work, "unrelated.ts"), "x\n");
		git(work, "add", "unrelated.ts");
		git(work, "commit", "-qm", "fix: something");
		const d = push(
			work,
			"git push origin HEAD:refs/heads/feat HEAD~1:refs/heads/other",
			{ agent_id: "a1" },
		);
		assert.equal(d?.permissionDecision, "deny");
		assert.match(d.permissionDecisionReason, /unrelated\.ts/);
	});
	it("does not apply the agent guards to the developer's push", () => {
		const { work } = withRunner();
		writeFileSync(join(work, ".stamp-ok"), "");
		writeFileSync(join(work, "unrelated.ts"), "x\n");
		git(work, "add", "unrelated.ts");
		git(work, "commit", "-qm", "feat: more");
		assert.equal(push(work, "git push"), null);
	});
});
