import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
	countTests,
	guardPush,
	packageOf,
	scopeViolations,
	testGuardFindings,
} from "./pr-guards.mjs";

const SCRIPT = join(dirname(fileURLToPath(import.meta.url)), "pr-guards.mjs");

describe("scope", () => {
	const prFiles = [
		"services/wallet-api/src/routes/a.ts",
		"openspec/changes/foo/tasks.md",
	];
	it("allows the PR's files, tests in its packages, changesets and its OpenSpec change", () => {
		assert.deepEqual(
			scopeViolations({
				prFiles,
				agentFiles: [
					"services/wallet-api/src/routes/a.ts",
					"services/wallet-api/test/a.test.ts",
					"services/wallet-api/src/routes/a.spec.ts",
					".changeset/quick-fix.md",
					"openspec/changes/foo/design.md",
					"openspec/specs/foo/spec.md",
					"openspec/changes/archive/2026-12-02-foo/proposal.md",
				],
			}),
			[],
		);
	});
	it("flags other files, including tests of untouched packages", () => {
		assert.deepEqual(
			scopeViolations({
				prFiles,
				agentFiles: [
					"services/wallet-api/src/lib/shared.ts",
					"packages/wallet-core/test/x.test.ts",
					"package.json",
				],
			}),
			[
				"services/wallet-api/src/lib/shared.ts",
				"packages/wallet-core/test/x.test.ts",
				"package.json",
			],
		);
	});
	it("does not allow openspec/specs without an OpenSpec change in the PR", () =>
		assert.deepEqual(
			scopeViolations({
				prFiles: ["a.ts"],
				agentFiles: ["openspec/specs/x/spec.md"],
			}),
			["openspec/specs/x/spec.md"],
		));
	it("finds a path's package", () => {
		assert.equal(packageOf("services/bundler/src/x.ts"), "services/bundler");
		assert.equal(packageOf("scripts/x.mjs"), ".");
	});
});

describe("test integrity", () => {
	const change = (over) => ({
		path: "src/a.ts",
		status: "M",
		before: "",
		after: "",
		added: [],
		...over,
	});
	it("counts test cases, including .each and Foundry tests", () =>
		assert.equal(
			countTests(
				"it('a', ()=>{}); test(\"b\", ()=>{}); it.each([1])('c', ()=>{}); function testFoo() public {}",
			),
			4,
		));
	it("flags a deleted test file", () =>
		assert.deepEqual(
			testGuardFindings([
				change({ path: "services/x/test/a.test.ts", status: "D" }),
			]),
			["services/x/test/a.test.ts: deletes a test file"],
		));
	it("flags removed test cases", () =>
		assert.match(
			testGuardFindings([
				change({
					path: "src/a.test.ts",
					before: "it('a', f); it('b', f);",
					after: "it('a', f);",
				}),
			]).join(),
			/removes 1 test case\(s\) \(2 → 1\)/,
		));
	it("flags skips and suppressions on added lines", () => {
		const found = testGuardFindings([
			change({
				path: "src/a.test.ts",
				added: [
					"it.skip('flaky', f)",
					"// @ts-expect-error",
					"  // biome-ignore lint/x: y",
					"vm.skip(true);",
				],
			}),
		]);
		assert.equal(found.length, 4);
	});
	// Built from parts, so that this file's own lines do not trip the guard on a push.
	it("flags conditional skips and skip options", () => {
		const lines = [
			`it.${"skipIf"}(true)('x', f)`,
			`describe.${"runIf"}(false)('y', f)`,
			`test('z', { ${"skip"}: true }, f)`,
			`it('w', { ${"todo"}: "later" }, f)`,
			`test('v', { ${"only"}: true }, f)`,
		];
		const found = testGuardFindings([
			change({ path: "src/a.test.ts", added: lines }),
		]);
		assert.equal(found.length, lines.length, found.join("\n"));
	});
	it("flags the Playwright and security scanner configs", () => {
		const found = testGuardFindings([
			change({ path: "e2e/playwright.config.ts" }),
			change({ path: ".gitleaks.toml" }),
			change({ path: "packages/contracts/slither.config.json" }),
		]);
		assert.equal(found.length, 3, found.join("\n"));
	});
	it("flags guarded files", () => {
		const found = testGuardFindings([
			change({ path: "security/accepted-findings.json" }),
			change({
				path: ".github/workflows/ci.yml",
				added: ["continue-on-error: true"],
			}),
			change({ path: "packages/x/vitest.config.ts" }),
		]);
		assert.equal(found.filter((f) => !f.includes("silently")).length, 3);
		assert.ok(found.some((f) => f.includes("lets a CI step fail silently")));
	});
	it("leaves ordinary code and new tests alone", () =>
		assert.deepEqual(
			testGuardFindings([
				change({ added: ["const x = 1;"] }),
				change({
					path: "src/a.test.ts",
					before: "it('a', f);",
					after: "it('a', f); it('b', f);",
					added: ["it('b', f);"],
				}),
			]),
			[],
		));
});

// A clone with a bare origin: main has one file, the PR branch feat changes services/a, and the
// agent's commits sit on top of origin/feat.
function setup() {
	const root = mkdtempSync(join(tmpdir(), "pr-guards-"));
	const origin = join(root, "origin.git");
	const work = join(root, "work");
	const g = (...args) =>
		execFileSync("git", args, { cwd: work, encoding: "utf8" }).trim();
	execFileSync("git", ["init", "-q", "--bare", "-b", "main", origin]);
	execFileSync("git", ["clone", "-q", origin, work], { stdio: "ignore" });
	g("config", "user.email", "t@example.com");
	g("config", "user.name", "t");
	const write = (p, c) => {
		mkdirSync(dirname(join(work, p)), { recursive: true });
		writeFileSync(join(work, p), c);
	};
	write("README.md", "x\n");
	g("add", "-A");
	g("commit", "-qm", "init");
	g("push", "-q", "origin", "HEAD:main");
	g("switch", "-qc", "feat");
	write("services/a/src/x.ts", "export const x = 1;\n");
	write("services/a/test/x.test.ts", "it('a', f);\nit('b', f);\n");
	g("add", "-A");
	g("commit", "-qm", "feat");
	g("push", "-q", "-u", "origin", "feat");
	return { root, work, g, write };
}

describe("guardPush on a real repository", () => {
	it("is clean for an in-scope fix", () => {
		const { work, g, write } = setup();
		write("services/a/src/x.ts", "export const x = 2;\n");
		g("commit", "-qam", "fix: x");
		assert.deepEqual(guardPush(work, { rev: "HEAD", branch: "feat" }), {
			scope: [],
			tests: [],
		});
	});
	it("reports out-of-scope files and removed tests", () => {
		const { work, g, write } = setup();
		write("services/b/src/y.ts", "y\n");
		write("services/a/test/x.test.ts", "it('a', f);\n");
		g("add", "-A");
		g("commit", "-qm", "fix: wider");
		const r = guardPush(work, { rev: "HEAD", branch: "feat" });
		assert.deepEqual(r.scope, ["services/b/src/y.ts"]);
		assert.match(r.tests.join(), /removes 1 test case/);
	});
	it("has nothing to compare for a branch origin does not have", () => {
		const { work, g } = setup();
		g("switch", "-qc", "new-branch");
		assert.deepEqual(guardPush(work, { rev: "HEAD", branch: "new-branch" }), {
			scope: [],
			tests: [],
		});
	});
	it("fails instead of treating every file as out of scope when the base is missing", () => {
		const { work, g, write } = setup();
		write("services/a/src/x.ts", "export const x = 2;\n");
		g("commit", "-qam", "fix: x");
		assert.throws(
			() => guardPush(work, { rev: "HEAD", branch: "feat", base: "stacked" }),
			/cannot list the PR's files[\s\S]*git fetch origin stacked feat/,
		);
	});
	it("exits 1 from the CLI with the findings", () => {
		const { work, g } = setup();
		rmSync(join(work, "services/a/test/x.test.ts"));
		g("commit", "-qam", "chore: drop test");
		const r = spawnSync("node", [SCRIPT, "test-guard", "--rev", "HEAD"], {
			cwd: work,
			encoding: "utf8",
		});
		assert.equal(r.status, 1);
		assert.match(r.stdout, /deletes a test file/);
	});
});
