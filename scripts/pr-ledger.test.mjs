import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
	CONTRACTS_PREFIX,
	coverage,
	gitMeasure,
	interdiff,
	isSubstantial,
	LEDGER_MARKER,
	latest,
	parseLedger,
	pipelineCommits,
	readiness,
	renderLedger,
	SUBSTANTIAL_LINES,
	sumNumstat,
	validateEntry,
} from "./pr-ledger.mjs";

const SCRIPT = join(dirname(fileURLToPath(import.meta.url)), "pr-ledger.mjs");
const A = "a".repeat(40);
const B = "b".repeat(40);
const C = "c".repeat(40);

const entry = (over) => ({
	stage: "internal",
	effort: "high",
	sha: A,
	at: "2026-12-01T10:00:00Z",
	outcome: "fixed",
	...over,
});
const small = () => ({ lines: 12, paths: ["services/wallet-api/src/x.ts"] });

describe("ledger document", () => {
	it("round-trips through render and parse", () => {
		const ledger = {
			entries: [entry({ fixed: 3, deferred: 1, fixCommits: [B] })],
		};
		const body = renderLedger(ledger);
		assert.ok(body.startsWith(LEDGER_MARKER));
		assert.match(
			body,
			/\| internal \| high \| `aaaaaaaa` \| fixed \| 3 \| 1 \|/,
		);
		assert.deepEqual(parseLedger(body), ledger);
	});

	it("ignores comments that are not a ledger", () => {
		assert.equal(parseLedger("LGTM"), null);
		assert.equal(parseLedger(`quoted ${LEDGER_MARKER}`), null);
	});

	it("rejects a ledger without its JSON block", () => {
		assert.throws(
			() => parseLedger(`${LEDGER_MARKER}\nno data`),
			/no JSON block/,
		);
	});

	it("rejects a ledger whose JSON has no entries", () => {
		assert.throws(
			() => parseLedger(`${LEDGER_MARKER}\n\`\`\`json\n{}\n\`\`\``),
			/no entries/,
		);
	});
});

describe("validateEntry", () => {
	it("accepts a complete internal entry", () => validateEntry(entry()));
	it("needs a full SHA", () =>
		assert.throws(
			() => validateEntry(entry({ sha: "abc123" })),
			/40-character/,
		));
	it("needs an effort for internal", () =>
		assert.throws(() => validateEntry(entry({ effort: undefined })), /effort/));
	it("needs a change for archive", () =>
		assert.throws(
			() =>
				validateEntry(
					entry({ stage: "archive", outcome: "archived", effort: undefined }),
				),
			/change/,
		));
	it("rejects an unknown outcome", () =>
		assert.throws(() => validateEntry(entry({ outcome: "great" })), /outcome/));
	it("rejects a short fix commit", () =>
		assert.throws(
			() => validateEntry(entry({ fixCommits: ["abc"] })),
			/not a full SHA/,
		));
});

describe("latest and pipelineCommits", () => {
	const entries = [
		entry({ sha: A, effort: "medium" }),
		entry({ sha: B, fixCommits: [C] }),
		entry({ stage: "copilot", effort: undefined, sha: C, fixCommits: [A] }),
	];
	it("finds the latest entry of a stage and effort", () => {
		assert.equal(latest(entries, "internal").sha, B);
		assert.equal(latest(entries, "internal", "medium").sha, A);
		assert.equal(latest(entries, "archive"), undefined);
	});
	it("collects every pipeline commit", () =>
		assert.deepEqual([...pipelineCommits(entries)].sort(), [A, C]));
});

describe("isSubstantial", () => {
	it("is small under the threshold", () =>
		assert.equal(isSubstantial(small()).substantial, false));
	it("is substantial over the threshold", () =>
		assert.equal(
			isSubstantial({ lines: SUBSTANTIAL_LINES + 1, paths: ["a.ts"] })
				.substantial,
			true,
		));
	it("is substantial for any contract change", () => {
		const v = isSubstantial({
			lines: 1,
			paths: [`${CONTRACTS_PREFIX}GianoSmartWallet.sol`],
		});
		assert.equal(v.substantial, true);
		assert.match(v.reason, /GianoSmartWallet/);
	});
	it("is substantial when the change cannot be measured", () =>
		assert.equal(isSubstantial({ unknown: "gone" }).substantial, true));
});

describe("coverage", () => {
	const never = () => assert.fail("must not measure");
	it("is not covered without an entry", () => {
		const r = coverage([], "internal", {
			effort: "high",
			head: A,
			measure: never,
		});
		assert.equal(r.covered, false);
		assert.match(r.reason, /no internal \(effort high\) review/);
	});
	it("does not count a lower effort", () =>
		assert.equal(
			coverage([entry({ effort: "low" })], "internal", {
				effort: "high",
				head: A,
				measure: never,
			}).covered,
			false,
		));
	it("is covered on the reviewed head without measuring", () =>
		assert.equal(
			coverage([entry()], "internal", {
				effort: "high",
				head: A,
				measure: never,
			}).covered,
			true,
		));
	it("is covered after a small change", () =>
		assert.equal(
			coverage([entry()], "internal", {
				effort: "high",
				head: B,
				measure: small,
			}).covered,
			true,
		));
	it("is not covered after a substantial change", () => {
		const r = coverage([entry()], "internal", {
			effort: "high",
			head: B,
			measure: () => ({ lines: 500, paths: ["x"] }),
		});
		assert.equal(r.covered, false);
		assert.match(r.reason, /500 changed lines/);
	});
});

describe("readiness", () => {
	const copilot = entry({
		stage: "copilot",
		effort: undefined,
		outcome: "fixed",
	});
	it("is ready with both reviews on the head and nothing pending", () =>
		assert.deepEqual(
			readiness([entry(), copilot], { head: A, measure: small }),
			{ ready: true, missing: [] },
		));
	it("names a missing Copilot review", () => {
		const r = readiness([entry()], { head: A, measure: small });
		assert.equal(r.ready, false);
		assert.match(r.missing.join(), /Copilot review: no copilot review/);
	});
	it("names pending decisions", () => {
		const r = readiness(
			[
				entry(),
				{ ...copilot, outcome: "decisions-pending", notes: "API change" },
			],
			{ head: A, measure: small },
		);
		assert.equal(r.ready, false);
		assert.match(
			r.missing.join(),
			/copilot: decisions are pending \(API change\)/,
		);
	});
	it("clears a decision when a later entry of the stage is recorded", () => {
		const r = readiness(
			[entry({ outcome: "decisions-pending" }), entry(), copilot],
			{ head: A, measure: small },
		);
		assert.equal(r.ready, true);
	});
});

describe("patch arithmetic", () => {
	it("sums numstat, counting binaries as zero lines", () =>
		assert.deepEqual(sumNumstat("3\t1\ta.ts\n-\t-\tlogo.png\n"), {
			lines: 4,
			paths: ["a.ts", "logo.png"],
		}));
	it("finds no difference between equal patches", () => {
		const p = "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n";
		assert.deepEqual(interdiff(p, p.replace("@@ -1 +1 @@", "@@ -9 +9 @@")), {
			lines: 0,
			paths: [],
		});
	});
	it("counts lines that differ between two patches", () => {
		const before = "diff --git a/x b/x\n--- a/x\n+++ b/x\n+one\n";
		const after =
			"diff --git a/x b/x\n--- a/x\n+++ b/x\n+one\n+two\ndiff --git a/y b/y\n+y\n";
		assert.deepEqual(interdiff(before, after), { lines: 2, paths: ["x", "y"] });
	});
});

// A throwaway repository: main with one commit, and a PR branch on top of it.
function scratchRepo() {
	const dir = mkdtempSync(join(tmpdir(), "pr-ledger-"));
	const g = (...args) =>
		execFileSync("git", args, { cwd: dir, encoding: "utf8" }).trim();
	g("init", "-q", "-b", "main");
	g("config", "user.email", "t@example.com");
	g("config", "user.name", "t");
	const commit = (path, content, msg) => {
		execFileSync("mkdir", ["-p", dirname(join(dir, path))]);
		writeFileSync(join(dir, path), content);
		g("add", "-A");
		g("commit", "-qm", msg);
		return g("rev-parse", "HEAD");
	};
	commit("README.md", "hello\n", "init");
	g("update-ref", "refs/remotes/origin/main", "HEAD");
	g("switch", "-qc", "feat");
	return { dir, g, commit };
}

const lines = (n, tag) =>
	`${Array.from({ length: n }, (_, i) => `${tag} ${i}`).join("\n")}\n`;

describe("gitMeasure", () => {
	it("counts the commits since the reviewed one", () => {
		const { dir, commit } = scratchRepo();
		const reviewed = commit("src/a.ts", lines(10, "a"), "work");
		const head = commit("src/b.ts", lines(5, "b"), "more");
		const m = gitMeasure({ cwd: dir, head, base: "main", exclude: new Set() })(
			reviewed,
		);
		assert.deepEqual(m, { lines: 5, paths: ["src/b.ts"] });
	});

	it("leaves out the pipeline's own commits", () => {
		const { dir, commit } = scratchRepo();
		const reviewed = commit("src/a.ts", lines(10, "a"), "work");
		const fix = commit("src/a.ts", lines(400, "fix"), "fix: review finding");
		const head = commit("src/c.ts", lines(2, "c"), "small");
		const m = gitMeasure({
			cwd: dir,
			head,
			base: "main",
			exclude: new Set([fix]),
		})(reviewed);
		assert.deepEqual(m, { lines: 2, paths: ["src/c.ts"] });
	});

	it("flags a contract change", () => {
		const { dir, commit } = scratchRepo();
		const reviewed = commit("src/a.ts", "a\n", "work");
		const head = commit(
			`${CONTRACTS_PREFIX}W.sol`,
			"contract W {}\n",
			"contract",
		);
		const m = gitMeasure({ cwd: dir, head, base: "main", exclude: new Set() })(
			reviewed,
		);
		assert.equal(isSubstantial(m).substantial, true);
	});

	it("compares patches after a rebase", () => {
		const { dir, g, commit } = scratchRepo();
		const reviewed = commit("src/a.ts", lines(10, "a"), "work");
		g("switch", "-q", "main");
		commit("other.md", lines(1000, "main"), "unrelated main work");
		g("update-ref", "refs/remotes/origin/main", "HEAD");
		g("switch", "-q", "feat");
		g("rebase", "-q", "main");
		const head = g("rev-parse", "HEAD");
		const m = gitMeasure({ cwd: dir, head, base: "main", exclude: new Set() })(
			reviewed,
		);
		assert.deepEqual(
			m,
			{ lines: 0, paths: [] },
			"main's 1000 lines are not the PR's change",
		);
	});

	it("reports a reviewed commit that does not exist", () => {
		const { dir, g } = scratchRepo();
		const m = gitMeasure({
			cwd: dir,
			head: g("rev-parse", "HEAD"),
			base: "main",
			exclude: new Set(),
		})(C);
		assert.match(m.unknown, /not available/);
	});
});

// The CLI against a fake `gh` that keeps the PR's comments and labels in a JSON file.
function fakeGh(head) {
	const dir = mkdtempSync(join(tmpdir(), "fake-gh-"));
	const state = join(dir, "state.json");
	writeFileSync(
		state,
		JSON.stringify({
			comments: [{ id: 1, body: "LGTM" }],
			labels: [],
			nextId: 2,
		}),
	);
	const bin = join(dir, "gh");
	writeFileSync(
		bin,
		`#!/usr/bin/env node
const fs = require("node:fs");
const s = JSON.parse(fs.readFileSync(${JSON.stringify(state)}, "utf8"));
const a = process.argv.slice(2);
const save = () => fs.writeFileSync(${JSON.stringify(state)}, JSON.stringify(s));
const input = () => JSON.parse(fs.readFileSync(0, "utf8"));
if (a[0] === "api" && a.includes("--paginate")) { process.stdout.write(JSON.stringify([s.comments])); }
else if (a[0] === "api" && a.includes("PATCH")) { const id = Number(a.find((x) => x.includes("/comments/")).split("/").pop()); s.comments.find((c) => c.id === id).body = input().body; save(); }
else if (a[0] === "api" && a.includes("POST")) { s.comments.push({ id: s.nextId++, body: input().body }); save(); }
else if (a[0] === "pr" && a[1] === "view") { process.stdout.write(JSON.stringify({ number: 7, headRefOid: ${JSON.stringify(head)}, headRefName: "feat", baseRefName: "main", isDraft: true, labels: [], url: "u" })); }
else if (a[0] === "pr" && a[1] === "edit") { s.labels.push(a[a.indexOf("--add-label") + 1]); save(); }
else { process.stderr.write("unexpected gh " + a.join(" ")); process.exit(1); }
`,
	);
	chmodSync(bin, 0o755);
	return { dir, read: () => JSON.parse(readFileSync(state, "utf8")) };
}

describe("CLI", () => {
	const run = (gh, cwd, ...args) =>
		spawnSync("node", [SCRIPT, ...args], {
			cwd,
			encoding: "utf8",
			env: { ...process.env, PATH: `${gh.dir}:${process.env.PATH}` },
		});

	it("creates one ledger comment, then updates it in place, and mirrors labels", () => {
		const { dir, g } = scratchRepo();
		const head = g("rev-parse", "HEAD");
		const gh = fakeGh(head);
		let r = run(
			gh,
			dir,
			"record",
			"7",
			"--stage",
			"internal",
			"--effort",
			"high",
			"--sha",
			head,
			"--outcome",
			"fixed",
			"--fixed",
			"2",
		);
		assert.equal(r.status, 0, r.stderr);
		r = run(
			gh,
			dir,
			"record",
			"7",
			"--stage",
			"copilot",
			"--sha",
			head,
			"--outcome",
			"clean",
			"--review-id",
			"99",
		);
		assert.equal(r.status, 0, r.stderr);
		const s = gh.read();
		const ledgers = s.comments.filter((c) => c.body.startsWith(LEDGER_MARKER));
		assert.equal(ledgers.length, 1, "exactly one ledger comment");
		assert.deepEqual(
			parseLedger(ledgers[0].body).entries.map((e) => e.stage),
			["internal", "copilot"],
		);
		assert.deepEqual(s.labels, ["ai-review:high", "ai-review:copilot"]);
	});

	it("answers covers and ready with exit codes", () => {
		const { dir, g } = scratchRepo();
		const head = g("rev-parse", "HEAD");
		const gh = fakeGh(head);
		assert.equal(
			run(gh, dir, "covers", "7", "internal", "--effort", "high").status,
			1,
		);
		run(
			gh,
			dir,
			"record",
			"7",
			"--stage",
			"internal",
			"--effort",
			"high",
			"--sha",
			head,
			"--outcome",
			"clean",
		);
		const covers = run(gh, dir, "covers", "7", "internal", "--effort", "high");
		assert.equal(covers.status, 0, covers.stdout + covers.stderr);
		const notReady = run(gh, dir, "ready", "7");
		assert.equal(notReady.status, 1);
		assert.match(notReady.stdout, /Copilot review/);
		run(
			gh,
			dir,
			"record",
			"7",
			"--stage",
			"copilot",
			"--sha",
			head,
			"--outcome",
			"clean",
		);
		assert.equal(run(gh, dir, "ready", "7").status, 0);
	});

	it("refuses an invalid entry without writing", () => {
		const { dir, g } = scratchRepo();
		const gh = fakeGh(g("rev-parse", "HEAD"));
		const r = run(
			gh,
			dir,
			"record",
			"7",
			"--stage",
			"internal",
			"--sha",
			"abc",
			"--outcome",
			"fixed",
		);
		assert.equal(r.status, 2);
		assert.equal(gh.read().comments.length, 1);
	});
});
