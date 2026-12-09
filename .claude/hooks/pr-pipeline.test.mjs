import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import {
	chmodSync,
	mkdirSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { LEDGER_MARKER, renderLedger } from "../../scripts/pr-ledger.mjs";
import {
	CI_DEADLINE_MS,
	COPILOT_BOT,
	COPILOT_DEADLINE_MS,
	ciState,
	ciWait,
	classify,
	commandStart,
	copilotRequestedAt,
	copilotReview,
	copilotVerdict,
	copilotWait,
	fileClaim,
	firstWake,
	LOCK_TTL_MS,
	lockLive,
	MAX_GH_ERRORS,
	pushTargets,
	shouldNudge,
	simpleCommands,
	taskCounts,
	tokenize,
	touchedChanges,
	unwrap,
	waitHome,
} from "./pr-pipeline.mjs";
import { mayConcern } from "./pr-pipeline-entry.mjs";

const HOOK = join(dirname(fileURLToPath(import.meta.url)), "pr-pipeline.mjs");
const ENTRY = join(
	dirname(fileURLToPath(import.meta.url)),
	"pr-pipeline-entry.mjs",
);
const SH_ENTRY = join(
	dirname(fileURLToPath(import.meta.url)),
	"pr-pipeline-entry.sh",
);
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
			assert.ok(ev[0].args.includes("--force"), cmd);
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
	it("reads the branch of gh pr create, so its first CI gets a wait", () => {
		assert.deepEqual(classify("gh pr create --draft --head feat/x -t t"), [
			{ kind: "create", draft: true, head: "feat/x" },
		]);
		assert.deepEqual(classify("cd ../wt && gh pr create -d"), [
			{ kind: "create", draft: true, cwd: "../wt" },
		]);
	});
	it("reads the commit an arm ci line names", () => {
		const sha = "0123456789abcdef0123456789abcdef01234567";
		assert.deepEqual(
			classify(`node .claude/hooks/pr-pipeline.mjs arm ci 7 --sha ${sha}`),
			[{ kind: "arm", stage: "ci", pr: 7, sha }],
		);
		assert.deepEqual(
			classify("node .claude/hooks/pr-pipeline.mjs arm ci 7 --sha abc123"),
			[{ kind: "arm", stage: "ci", pr: 7 }],
			"only a full SHA",
		);
	});
	it("marks a gh pr ready that xargs runs: its PR comes from stdin", () => {
		for (const command of [
			"echo 7 | xargs gh pr ready",
			"echo 7 | xargs -I{} gh pr ready {}",
			"echo 7 | env xargs -n 1 gh pr ready 8",
		])
			assert.equal(
				classify(command).find((e) => e.kind === "ready")?.stdin,
				true,
				command,
			);
		assert.equal(classify("gh pr ready 7")[0].stdin, undefined);
	});
	it("sees gh pr ready in a here-document a shell reads", () => {
		for (const command of [
			"cat <<EOF | bash\ngh pr ready 7\nEOF",
			"bash <<'EOF'\necho x && gh pr ready 7\nEOF",
			"sh -s <<-EOF\n\tgh pr ready 7\n\tEOF",
		])
			assert.deepEqual(
				classify(command).filter((e) => e.kind === "ready"),
				[{ kind: "ready", pr: 7, undo: false }],
				command,
			);
		assert.deepEqual(
			classify("cat <<EOF | bash -c 'cat > x'\ngh pr ready 7\nEOF"),
			[],
			"bash -c runs its own command; the body is its data",
		);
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
	it("reads the PR of a Copilot request after any gh pr edit flag with a value", () => {
		for (const flags of [
			"--remove-reviewer alice",
			"-m v2",
			"--milestone v2",
			"--remove-assignee bob",
			"--add-project Roadmap",
			"--remove-project Roadmap",
		])
			assert.deepEqual(
				classify(`gh pr edit ${flags} --add-reviewer @copilot 412`),
				[{ kind: "copilot", pr: 412 }],
				flags,
			);
	});
	it("sees gh pr ready inside command substitutions and eval", () => {
		for (const command of [
			"echo `gh pr ready 412`",
			'echo "`gh pr ready 412`"',
			'echo "$(gh pr ready 412)"',
			"echo $(gh pr ready 412)",
			"eval 'gh pr ready 412'",
			'x="$(echo "$(gh pr ready 412)")"',
		])
			assert.deepEqual(
				classify(command).filter((e) => e.kind === "ready"),
				[{ kind: "ready", pr: 412, undo: false }],
				command,
			);
	});
	it("does not take quoted text or a here-document for a substitution", () => {
		assert.deepEqual(classify("git commit -m 'see `gh pr ready 5`'"), []);
		assert.deepEqual(classify('git commit -m "see \\`gh pr ready 5\\`"'), []);
		// A commit message with parentheses, quotes and backticks in a here-document, then a push.
		const commit = [
			`git commit -m "$(cat <<'EOF'`,
			"fix: x (G1)",
			"",
			'1) Say "hi"; it\'s `gh pr ready 5` (after the review',
			"EOF",
			`)" && git push origin HEAD:refs/heads/feat`,
		].join("\n");
		assert.deepEqual(
			classify(commit).map((e) => e.kind),
			["push"],
		);
	});
	it("takes no push or wait from a substitution", () =>
		assert.deepEqual(classify('echo "$(git push origin feat)"'), []));
	it("reads a GraphQL markPullRequestReadyForReview as a ready event", () =>
		assert.deepEqual(
			classify(
				`gh api graphql -f query='mutation { markPullRequestReadyForReview(input: {pullRequestId: "x"}) { clientMutationId } }'`,
			),
			[{ kind: "ready", pr: null, api: true, undo: false }],
		));
	it("reads the repository gh pr ready names", () => {
		assert.equal(classify("gh pr ready -R Org/Other 7")[0].repo, "org/other");
		assert.equal(
			classify("gh pr ready --repo=org/other 7")[0].repo,
			"org/other",
		);
		assert.equal(
			classify("gh pr ready https://github.com/Org/Other/pull/7")[0].repo,
			"org/other",
		);
		assert.equal(classify("gh pr ready 7")[0].repo, undefined);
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
	it("skips a dry run, which updates nothing", () => {
		assert.deepEqual(pushTargets(["--dry-run", "origin", "feat"]), []);
		assert.deepEqual(pushTargets(["-n", "origin", "HEAD:refs/heads/feat"]), []);
		assert.deepEqual(pushTargets(["-nv", "origin", "feat"]), []);
		assert.equal(
			pushTargets(["-u", "--no-verify", "origin", "feat"]).length,
			1,
		);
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
	it("does not take skipped checks for a result", () => {
		// A draft's Docker, E2E and CodeQL skip at once, before ci.yml may be queued.
		const skipped = [
			{ bucket: "skipping", name: "Enumerate images", workflow: "Docker" },
			{ bucket: "skipping", name: "CodeQL analysis", workflow: "CodeQL" },
		];
		assert.deepEqual(ciState(skipped), { state: "none" });
		assert.equal(
			ciState([...skipped, { bucket: "pending", name: "lint", workflow: "CI" }])
				.state,
			"pending",
		);
		assert.equal(
			ciState([...skipped, { bucket: "pass", name: "lint", workflow: "CI" }])
				.state,
			"pass",
		);
	});
	it("does not count the local-ci statuses as GitHub CI", () => {
		const local = [
			{ bucket: "pass", name: "local-ci", workflow: "" },
			{ bucket: "pass", name: "local-ci/quick", workflow: "" },
			{ bucket: "pass", name: "local-ci/full", workflow: "" },
		];
		assert.deepEqual(ciState(local), { state: "none" });
		assert.equal(
			ciState([...local, { bucket: "pending", name: "lint", workflow: "CI" }])
				.state,
			"pending",
		);
		assert.equal(
			ciState([...local, { bucket: "pass", name: "lint", workflow: "CI" }])
				.state,
			"pass",
		);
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
	it("watches a newer head that no other wait claimed", async () => {
		const c = clock();
		const taken = [];
		const r = await ciWait({
			number: 7,
			sha: SHA,
			...c,
			view: () => pr({ headRefOid: NEW }),
			checks: () => [
				{ bucket: "fail", name: "Lint", workflow: "CI", link: "l" },
			],
			isAncestor: () => false,
			claim: { take: (sha) => taken.push(sha), mine: () => true, release() {} },
		});
		assert.equal(r.code, 2);
		assert.match(r.message, /CI failed on PR #7 at bbbbbbbb/);
		assert.deepEqual(taken, [SHA, NEW]);
	});
	it("ends quietly when a newer wait claimed the PR", async () => {
		const c = clock();
		let released = false;
		const r = await ciWait({
			number: 7,
			sha: SHA,
			...c,
			view: () => assert.fail("no GitHub call once another wait owns the PR"),
			checks: () => assert.fail(),
			isAncestor: () => false,
			claim: {
				take() {},
				mine: () => false,
				release: () => {
					released = true;
				},
			},
		});
		assert.deepEqual(r, { code: 0, message: "another wait watches PR #7" });
		assert.ok(released);
	});
	it("lets the newest of two waits for a PR own it, through the state file", async () => {
		const { work } = repoWithRemote();
		const older = fileClaim(work, 7);
		const newer = fileClaim(work, 7);
		older.take(SHA);
		assert.ok(older.mine());
		newer.take(NEW);
		assert.ok(
			!older.mine(),
			"a newer wait stops the older one at its next poll",
		);
		assert.ok(newer.mine());
		older.release(); // not the owner: leaves the claim
		assert.ok(newer.mine());
		const c = clock();
		const r = await ciWait({
			number: 7,
			sha: SHA,
			...c,
			view: () => pr(),
			checks: () => [{ bucket: "pass" }],
			isAncestor: () => false,
			claim: older,
		});
		assert.equal(r.code, 0, "the older wait re-claims at start, then finishes");
		assert.ok(
			fileClaim(work, 7).mine(),
			"after it finished, the PR is unclaimed",
		);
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
const GREEN = [{ name: "CI", bucket: "pass", workflow: "CI", link: "l" }];
function fakeGh(prJson, comments = [], checks = GREEN) {
	const dir = mkdtempSync(join(tmpdir(), "fake-gh-"));
	writeFileSync(
		join(dir, "gh"),
		`#!/usr/bin/env node
const a = process.argv.slice(2);
if (a[0] === "pr" && a[1] === "view") process.stdout.write(${JSON.stringify(JSON.stringify(prJson))});
else if (a[0] === "pr" && a[1] === "checks") process.stdout.write(${JSON.stringify(JSON.stringify(checks))});
else if (a[0] === "repo" && a[1] === "view") process.stdout.write("o/r\\n");
else if (a[0] === "api" && a.join(" ").includes("/statuses")) process.stdout.write("{}");
else if (a[0] === "api" && a.join(" ").includes("/comments")) process.stdout.write(${JSON.stringify(JSON.stringify([comments]))});
else if (a[0] === "api" && /\\/pulls\\/\\d+\\/files/.test(a.join(" "))) process.stdout.write(JSON.stringify([[{ filename: "a.txt" }]]));
else { process.stderr.write("unexpected: " + a.join(" ")); process.exit(1); }
`,
	);
	chmodSync(join(dir, "gh"), 0o755);
	return dir;
}

// Through the entry file, as .claude/settings.json runs the hooks.
function hook(event, input, { path, env = {} } = {}) {
	return spawnSync("node", [ENTRY, event], {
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

describe("pre-bash never gates a push", () => {
	it("allows the developer's and an agent's pushes, force pushes included", () => {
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
		for (const agent_id of [undefined, "a1"])
			for (const command of [
				"git push",
				"git commit -qam fix && git push origin HEAD:refs/heads/feat",
				"git push --force origin HEAD:refs/heads/feat",
			]) {
				const r = hook("pre-bash", {
					cwd: work,
					...(agent_id ? { agent_id } : {}),
					tool_input: { command },
				});
				assert.equal(r.status, 0, command);
				assert.equal(
					decision(r),
					null,
					`${agent_id ?? "developer"}: ${command}`,
				);
			}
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

	function setup(entries, prOver = {}, checks = GREEN) {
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
		return {
			work,
			head,
			path: fakeGh(prJson, [ledgerComment(entries(head))], checks),
		};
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
		assert.match(d.permissionDecisionReason, /stays a draft; not covered yet/);
		// The model is never told how to switch the gate off.
		assert.doesNotMatch(
			d.permissionDecisionReason,
			/ai-pipeline:off|skip the pipeline/,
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

	it("denies while the head's CI is not green", () => {
		const covered = (h) => [
			entry("internal", h),
			entry("security", h),
			entry("copilot", h),
			entry("classify", h, { outcome: "two-way" }),
		];
		for (const [checks, reason] of [
			[
				[{ name: "lint", bucket: "fail", workflow: "CI", link: "l" }],
				/CI: failing on the head: CI \/ lint/,
			],
			[
				[{ name: "lint", bucket: "pending", workflow: "CI", link: "l" }],
				/CI: still running/,
			],
			[[], /CI: no checks reported/],
			[
				[{ name: "local-ci", bucket: "pass", link: "l" }],
				/CI: no checks reported/,
			],
		]) {
			const { work, path } = setup(covered, {}, checks);
			const d = decision(
				hook(
					"pre-bash",
					{ cwd: work, tool_input: { command: "gh pr ready" } },
					{ path },
				),
			);
			assert.equal(d?.permissionDecision, "deny", String(reason));
			assert.match(d.permissionDecisionReason, reason);
		}
		// Skipped checks (a draft's Docker, E2E, CodeQL) beside green ones are green.
		const { work, path } = setup(covered, {}, [
			...GREEN,
			{
				name: "Build",
				bucket: "skipping",
				workflow: "Docker images",
				link: "l",
			},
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

	it("checks gh pr ready inside a substitution or eval", () => {
		const { work, path } = setup(() => []);
		for (const command of [
			"echo `gh pr ready 7`",
			'echo "$(gh pr ready 7)"',
			"eval 'gh pr ready 7'",
		])
			assert.equal(
				decision(
					hook("pre-bash", { cwd: work, tool_input: { command } }, { path }),
				)?.permissionDecision,
				"deny",
				command,
			);
	});

	it("denies marking ready through gh api", () => {
		const { work, path } = setup((h) => [
			entry("internal", h),
			entry("security", h),
			entry("copilot", h),
			entry("classify", h, { outcome: "two-way" }),
		]);
		const d = decision(
			hook(
				"pre-bash",
				{
					cwd: work,
					tool_input: {
						command: `gh api graphql -f query='mutation { markPullRequestReadyForReview(input: {pullRequestId: "x"}) { clientMutationId } }'`,
					},
				},
				{ path },
			),
		);
		assert.equal(d.permissionDecision, "deny");
		assert.match(d.permissionDecisionReason, /not through `gh api`/);
	});

	it("denies gh pr ready under xargs, and checks one in a here-document a shell reads", () => {
		const { work, path } = setup((h) => [
			entry("internal", h),
			entry("security", h),
			entry("copilot", h),
			entry("classify", h, { outcome: "two-way" }),
		]);
		const ready = (command) =>
			decision(
				hook("pre-bash", { cwd: work, tool_input: { command } }, { path }),
			);
		const d = ready("echo 7 | xargs gh pr ready");
		assert.equal(d?.permissionDecision, "deny");
		assert.match(d.permissionDecisionReason, /xargs/);
		assert.equal(ready("cat <<EOF | bash\ngh pr ready 7\nEOF"), null);
		const missing = setup(() => []);
		assert.equal(
			decision(
				hook(
					"pre-bash",
					{
						cwd: missing.work,
						tool_input: { command: "cat <<EOF | bash\ngh pr ready 7\nEOF" },
					},
					{ path: missing.path },
				),
			)?.permissionDecision,
			"deny",
		);
	});

	it("checks only this repository's PRs", () => {
		const { work, path } = setup((h) => [
			entry("internal", h),
			entry("security", h),
			entry("copilot", h),
			entry("classify", h, { outcome: "two-way" }),
		]);
		const ready = (command) =>
			decision(
				hook("pre-bash", { cwd: work, tool_input: { command } }, { path }),
			);
		for (const command of [
			"gh pr ready -R o/other 7",
			"gh pr ready https://github.com/o/other/pull/7",
		]) {
			const d = ready(command);
			assert.equal(d?.permissionDecision, "deny", command);
			assert.match(d.permissionDecisionReason, /PRs of o\/r only/);
		}
		assert.equal(ready("gh pr ready -R O/R 7"), null);
	});

	it("keeps the ledger marker in sync with the ledger script", () =>
		assert.ok(ledgerComment([]).body.startsWith(LEDGER_MARKER)));
});

describe("pre-bash Copilot request marker", () => {
	it("is written for the main session only", () => {
		const { work } = repoWithRemote();
		const markers = () => {
			try {
				return readdirSync(join(work, ".git", "pr-pipeline")).filter((f) =>
					f.startsWith("copilot-start-"),
				);
			} catch {
				return [];
			}
		};
		const command = "gh pr edit 7 --add-reviewer @copilot";
		hook("pre-bash", {
			cwd: work,
			agent_id: "a1",
			tool_use_id: "t1",
			tool_input: { command },
		});
		assert.deepEqual(markers(), []);
		hook("pre-bash", { cwd: work, tool_use_id: "t2", tool_input: { command } });
		assert.equal(markers().length, 1);
	});
});

describe("publish-local-ci", () => {
	/** A clone whose scripts/ci-local.mjs reports a stamp of `version` (null: none). */
	function setup(version) {
		const { work } = repoWithRemote();
		mkdirSync(join(work, "scripts"));
		writeFileSync(
			join(work, "scripts", "ci-local.mjs"),
			`if (process.argv.includes("--tier")) process.exit(2);
if (${JSON.stringify(version)} !== null) {
	process.stdout.write(JSON.stringify({ version: ${JSON.stringify(version)}, jobs: [{ id: "lint", status: "pass" }] }));
} else process.exit(1);
`,
		);
		const head = git(work, "rev-parse", "HEAD");
		return { work, head };
	}
	const publish = (work, path) =>
		spawnSync("node", [HOOK, "publish-local-ci"], {
			cwd: work,
			encoding: "utf8",
			env: { ...process.env, PATH: `${path}:${process.env.PATH}` },
		});
	const prOn = (head) => ({
		number: 7,
		state: "OPEN",
		headRefOid: head,
		labels: [],
	});

	it("says what it posted: one local-ci status", () => {
		const { work, head } = setup(2);
		const r = publish(work, fakeGh(prOn(head)));
		assert.equal(r.status, 0, r.stderr);
		assert.match(r.stdout, /^posted local-ci on /m);
		assert.doesNotMatch(r.stdout, /local-ci\//);
		assert.equal(r.stderr, "");
	});

	it("posts nothing for a stamp of the earlier tiered runner", () => {
		const { work, head } = setup(1);
		const r = publish(work, fakeGh(prOn(head)));
		assert.equal(r.status, 1);
		assert.equal(r.stdout, "");
	});

	it("fails when the commit has no stamp, and warns off the PR head", () => {
		const { work } = setup(null);
		const r = publish(work, fakeGh(prOn(NEW)));
		assert.equal(r.status, 1);
		assert.match(r.stderr, /no local CI stamp/);
		assert.match(r.stderr, /is not the head of PR #7/);
	});

	it("fails when GitHub refuses the status", () => {
		const { work, head } = setup(2);
		const dir = mkdtempSync(join(tmpdir(), "refusing-gh-"));
		writeFileSync(
			join(dir, "gh"),
			`#!/usr/bin/env node
const a = process.argv.slice(2);
if (a[0] === "pr") process.stdout.write(${JSON.stringify(JSON.stringify(prOn(head)))});
else { process.stderr.write("HTTP 422: No commit found for SHA"); process.exit(1); }
`,
		);
		chmodSync(join(dir, "gh"), 0o755);
		const r = publish(work, dir);
		assert.equal(r.status, 1);
		assert.match(r.stderr, /could not post local-ci .*HTTP 422/);
	});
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
		const head = git(work, "rev-parse", "HEAD");
		const r = failed(work, "git push && npm test");
		assert.equal(r.status, 0);
		const c = context(r);
		assert.equal(c.hookEventName, "PostToolUseFailure");
		assert.ok(
			c.additionalContext.includes(
				`landed: run \`node .claude/hooks/pr-pipeline.mjs arm ci 7 --sha ${head}\``,
			),
			c.additionalContext,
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
	it("exits non-zero when lock fails, so no caller thinks it holds the lock", () => {
		const outside = mkdtempSync(join(tmpdir(), "no-repo-"));
		const r = cli(outside, "lock", "9", "ci");
		assert.equal(r.status, 2);
		assert.match(r.stderr, /lock failed/);
		assert.doesNotMatch(r.stdout, /locked/);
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
	it("refreshes the holder's lock when it takes it again, before a push", () => {
		const { work } = repoWithRemote();
		const file = join(
			git(work, "rev-parse", "--path-format=absolute", "--git-common-dir"),
			"pr-pipeline",
			"13.lock",
		);
		assert.equal(cli(work, "lock", "13", "ci").status, 0);
		const old = new Date(Date.now() - LOCK_TTL_MS + 60_000).toISOString();
		writeFileSync(
			file,
			readFileSync(file, "utf8").replace(/"at":"[^"]+"/, `"at":"${old}"`),
		);
		assert.equal(cli(work, "lock", "13", "ci").status, 0);
		const at = Date.parse(JSON.parse(readFileSync(file, "utf8")).at);
		assert.ok(Date.now() - at < 60_000, "the lock's time is now again");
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

/** Every double-quoted command these tests classify, and forms that hide the words. */
function concerningCommands() {
	const source = readFileSync(fileURLToPath(import.meta.url), "utf8");
	const literals = [
		...source.matchAll(/classify\(\s*("(?:[^"\\\n]|\\.)*")/g),
	].map((m) => JSON.parse(m[1]));
	assert.ok(literals.length > 20, `found ${literals.length} literals`);
	return [...literals, ...TRICKY].filter((c) => classify(c).length > 0);
}

const TRICKY = [
	'g""h pr ready 7',
	"'g'h pr ready 7",
	"g\\\nh pr ready 7",
	"/opt/homebrew/bin/gh pr ready 7",
	"cd x && env A=1 timeout 60 gh pr ready 7",
	'bash -c "gh pr ready 7"',
	"cat <<EOF | bash\ngh pr ready 7\nEOF",
	"echo 'gh pr ready 7' | bash",
	"echo x\tbash <<< 'gh pr ready 7'",
	"echo 7 | xargs gh pr ready",
	"gi''t push origin HEAD",
	"gi\\\nt push origin HEAD",
	"node .claude/hooks/pr-pipeline.mjs arm ci 7",
	"gh api graphql -f query='mutation{markPullRequestReadyForReview(input:{pullRequestId:\"x\"}){clientMutationId}}'",
];

const UNRELATED = [
	"ls -la",
	"grep -rn foo src",
	"pnpm test",
	"cat a.txt | wc -l",
];

/** A `node` for the shell entry's PATH that only records its input and reports that it ran. */
const nodeStubs = new Map();
function nodeStub(exit) {
	if (!nodeStubs.has(exit)) {
		const bin = mkdtempSync(join(tmpdir(), "entry-sh-"));
		writeFileSync(
			join(bin, "node"),
			`#!/bin/sh\ncat > "${bin}/stdin"\necho "RAN $*"\nexit ${exit}\n`,
		);
		chmodSync(join(bin, "node"), 0o755);
		nodeStubs.set(exit, bin);
	}
	return nodeStubs.get(exit);
}

/** Run the shell entry on a hook input: whether it handed the input to Node, and what came through. */
function shellEntry(input, { nodeExit = 0 } = {}) {
	const bin = nodeStub(nodeExit);
	const r = spawnSync("sh", [SH_ENTRY, "pre-bash"], {
		input: typeof input === "string" ? input : JSON.stringify(input),
		encoding: "utf8",
		env: { PATH: `${bin}:/usr/bin:/bin` },
	});
	const ran = r.stdout.startsWith("RAN ");
	return {
		ran,
		status: r.status,
		stdout: r.stdout,
		stdin: ran ? readFileSync(join(bin, "stdin"), "utf8") : null,
	};
}

describe("the shell entry", () => {
	const bash = (command, extra = {}) => ({
		session_id: "s",
		cwd: "/work/git/sh/repo",
		hook_event_name: "PreToolUse",
		tool_name: "Bash",
		tool_input: { command, description: "Push the branch with git" },
		...extra,
	});

	it("hands Node every command that mayConcern passes", () => {
		for (const command of [
			...concerningCommands(),
			"bash /tmp/mark.sh",
			"sh ./mark.sh 7",
		])
			assert.ok(shellEntry(bash(command)).ran, command);
	});

	it("skips commands without the pipeline's words, whatever the other fields hold", () => {
		for (const command of [...UNRELATED, "ssh host uptime"]) {
			const r = shellEntry(
				bash(command, {
					tool_response: {
						stdout: 'git push; gh pr ready 7; "command":"gh pr ready 7"',
					},
				}),
			);
			assert.equal(r.ran, false, command);
			assert.equal(r.status, 0, command);
			assert.equal(r.stdout, "", command);
		}
	});

	it("passes the input, the event and Node's exit code through", () => {
		const input = bash("git push origin HEAD");
		const r = shellEntry(input, { nodeExit: 2 });
		assert.equal(r.stdout.trim(), `RAN ${ENTRY} pre-bash`);
		assert.deepEqual(JSON.parse(r.stdin), input);
		assert.equal(r.status, 2);
	});

	it("hands Node any input it cannot read", () => {
		assert.ok(shellEntry("not json").ran);
		assert.ok(shellEntry({ tool_name: "Bash", tool_input: {} }).ran);
	});

	it("reads indented JSON too", () => {
		const input = JSON.stringify(bash("ls -la"), null, 2);
		assert.equal(shellEntry(input).ran, false);
		assert.ok(shellEntry(JSON.stringify(bash("gh pr ready 7"), null, 2)).ran);
	});

	it("is what settings.json runs for every pipeline hook", () => {
		const settings = JSON.parse(
			readFileSync(join(dirname(SH_ENTRY), "..", "settings.json"), "utf8"),
		);
		const commands = Object.values(settings.hooks)
			.flat()
			.flatMap((g) => g.hooks.map((h) => h.command));
		assert.equal(commands.length, 4);
		for (const command of commands)
			assert.match(
				command,
				/^sh "\$CLAUDE_PROJECT_DIR\/\.claude\/hooks\/pr-pipeline-entry\.sh" /,
			);
	});
});

describe("the entry file", () => {
	it("passes every command that classify finds an event in", () => {
		for (const command of concerningCommands())
			assert.ok(mayConcern(command), command);
	});

	it("passes a shell that runs a script, which the gate reads", () => {
		const dir = mkdtempSync(join(tmpdir(), "entry-script-"));
		const script = join(dir, "mark.sh");
		writeFileSync(script, "#!/bin/sh\ngh pr ready 7\n");
		const command = `bash ${script}`;
		assert.ok(classify(command).length > 0);
		assert.ok(mayConcern(command));
		assert.ok(mayConcern(`sh ${script}`));
		assert.ok(!mayConcern("ssh host uptime"));
	});

	it("skips commands without the pipeline's words", () => {
		for (const command of UNRELATED)
			assert.equal(mayConcern(command), false, command);
	});

	it("exits at once, silent, for an unrelated command", () => {
		for (const event of [
			"pre-bash",
			"post-bash",
			"post-bash-failure",
			"wait",
		]) {
			const r = hook(event, {
				tool_input: { command: "ls -la" },
				cwd: tmpdir(),
			});
			assert.equal(r.status, 0, event);
			assert.equal(r.stdout, "", event);
			assert.equal(r.stderr, "", event);
		}
	});

	it("hands a pipeline command to the hook", () => {
		const r = hook("post-bash", {
			tool_input: { command: "gh pr create --title t --body b" },
			cwd: tmpdir(),
			agent_id: undefined,
		});
		assert.equal(r.status, 0);
		assert.match(
			JSON.parse(r.stdout).hookSpecificOutput.additionalContext,
			/opens PRs as drafts/,
		);
	});

	it("never blocks on bad input", () => {
		const r = spawnSync("node", [ENTRY, "pre-bash"], {
			input: "not json",
			encoding: "utf8",
		});
		assert.equal(r.status, 0);
		assert.match(r.stderr, /hook error/);
	});
});

describe("the ready gate sees every way to run gh pr ready", () => {
	const ready = (command) =>
		classify(command).filter((e) => e.kind === "ready" && !e.undo);
	it("reads gh's -R/--repo before the subcommand", () => {
		for (const command of [
			"gh pr -R appliedblockchain/giano ready 7",
			"gh -R appliedblockchain/giano pr ready 7",
			"gh --repo appliedblockchain/giano pr ready 7",
			"gh --repo=appliedblockchain/giano pr ready 7",
			"gh -Rappliedblockchain/giano pr ready 7",
		])
			assert.deepEqual(
				ready(command),
				[
					{
						kind: "ready",
						pr: 7,
						undo: false,
						repo: "appliedblockchain/giano",
					},
				],
				command,
			);
		assert.deepEqual(
			classify("gh -R o/r pr create --draft").map((e) => e.kind),
			["create"],
		);
	});
	it("treats a ready that a shell reads from a pipe, a here-string or a script as unknown", () => {
		const dir = mkdtempSync(join(tmpdir(), "gate-script-"));
		writeFileSync(join(dir, "mark.sh"), "#!/bin/sh\ngh pr ready 7\n");
		writeFileSync(join(dir, "other.sh"), "#!/bin/sh\necho already done\n");
		for (const command of [
			"echo 'gh pr ready 7' | bash",
			"printf 'gh pr ready 7' | sh",
			"bash <<< 'gh pr ready 7'",
			`bash ${join(dir, "mark.sh")}`,
			`cd ${dir} && bash mark.sh`,
		])
			assert.deepEqual(
				ready(command),
				[{ kind: "ready", pr: null, opaque: true, undo: false }],
				command,
			);
		// A here-document is read precisely; unrelated shell input is no event.
		assert.deepEqual(ready("cat <<EOF | bash\ngh pr ready 7\nEOF"), [
			{ kind: "ready", pr: 7, undo: false },
		]);
		for (const command of [
			"echo hi | bash",
			`bash ${join(dir, "other.sh")}`,
			"bash no-such-script.sh",
		])
			assert.deepEqual(ready(command), [], command);
	});
	it("denies the unknown ones without asking GitHub", () => {
		const r = hook("pre-bash", {
			cwd: tmpdir(),
			tool_input: { command: "echo 'gh pr ready 7' | bash" },
		});
		const d = decision(r);
		assert.equal(d.permissionDecision, "deny");
		assert.match(d.permissionDecisionReason, /cannot check it/);
	});
});
