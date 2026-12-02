import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
	checkDrift,
	checkManifestShape,
	checkRepository,
	readWorkflows,
	runsOnPullRequest,
	WORKFLOWS_DIR,
} from "./check-ci-local.mjs";

const step = { name: "s", cmd: ["true"] };
const local = (id, ci, over = {}) => ({
	id,
	ci,
	tier: "quick",
	always: true,
	run: [step],
	...over,
});

const WORKFLOWS = {
	"ci.yml":
		"on: pull_request\njobs:\n  lint:\n    runs-on: x\n  test:\n    runs-on: x\n",
	"deploy.yml":
		"on:\n  push:\n    branches: [main]\njobs:\n  deploy:\n    runs-on: x\n",
	"e2e.yml": "on: [push, pull_request]\njobs:\n  playwright:\n    runs-on: x\n",
	"paths.yml":
		"on:\n  pull_request:\n    paths: ['a/**']\njobs:\n  only-a:\n    runs-on: x\n",
};

test("pull_request triggers in each of the three forms", () => {
	assert.ok(runsOnPullRequest("pull_request"));
	assert.ok(runsOnPullRequest(["push", "pull_request"]));
	assert.ok(runsOnPullRequest({ pull_request: null }));
	assert.ok(runsOnPullRequest({ pull_request_target: { types: ["opened"] } }));
	assert.ok(!runsOnPullRequest({ push: null, schedule: [] }));
	assert.ok(!runsOnPullRequest(undefined));
});

test("a manifest covering every pull_request job passes, githubOnly entries included", () => {
	const { workflows, errors } = readWorkflows(WORKFLOWS);
	assert.deepEqual(errors, []);
	const jobs = [
		local("lint", ["ci.yml#lint", "ci.yml#test"]),
		local("only-a", ["paths.yml#only-a"]),
		{ id: "e2e", ci: ["e2e.yml#playwright"], githubOnly: "needs the stack" },
	];
	assert.deepEqual(checkDrift(jobs, workflows), []);
	assert.deepEqual(checkManifestShape(jobs), []);
});

test("a new CI job without a local entry fails and is named", () => {
	const { workflows } = readWorkflows(WORKFLOWS);
	const errors = checkDrift(
		[
			local("lint", ["ci.yml#lint"]),
			local("e2e", ["e2e.yml#playwright"]),
			local("a", ["paths.yml#only-a"]),
		],
		workflows,
	);
	assert.equal(errors.length, 1);
	assert.match(errors[0], /ci\.yml: job test runs on pull_request/);
	assert.match(errors[0], /"ci\.yml#test"/);
});

test("a job of a workflow that does not run on pull_request needs no entry", () => {
	const { workflows } = readWorkflows(WORKFLOWS);
	const errors = checkDrift(
		[
			local("lint", ["ci.yml#lint", "ci.yml#test"]),
			local("e2e", ["e2e.yml#playwright"]),
			local("a", ["paths.yml#only-a"]),
		],
		workflows,
	);
	assert.deepEqual(errors, []);
});

test("an entry naming a job or workflow that does not exist fails", () => {
	const { workflows } = readWorkflows(WORKFLOWS);
	const errors = checkDrift(
		[
			local("lint", ["ci.yml#lint", "ci.yml#test", "ci.yml#gone"]),
			local("e2e", ["e2e.yml#playwright", "nope.yml#x"]),
			local("a", ["paths.yml#only-a"]),
		],
		workflows,
	);
	assert.equal(errors.length, 2);
	assert.match(errors[0], /lint references "ci\.yml#gone"/);
	assert.match(errors[1], /e2e references "nope\.yml#x"/);
});

test("malformed entries fail", () => {
	const errors = checkManifestShape([
		local("a", ["ci.yml#a"]),
		local("a", ["ci.yml#b"]),
		local("no-ci", []),
		local("bad-tier", ["ci.yml#c"], { tier: "slow" }),
		local("never", ["ci.yml#d"], { always: false }),
		local("no-steps", ["ci.yml#e"], { run: [] }),
		local("bad-step", ["ci.yml#f"], { run: [{ name: "x", cmd: "make" }] }),
		{ id: "gh-no-reason", ci: ["ci.yml#g"], githubOnly: " " },
		{ id: "gh-with-run", ci: ["ci.yml#h"], githubOnly: "r", run: [step] },
	]);
	const text = errors.join("\n");
	assert.match(text, /entry a is a duplicate id/);
	assert.match(text, /no-ci needs `ci`/);
	assert.match(text, /bad-tier: tier must be/);
	assert.match(text, /never is neither `always` nor has `paths`/);
	assert.match(text, /no-steps has no run steps/);
	assert.match(text, /bad-step has a step without a name/);
	assert.match(text, /gh-no-reason: githubOnly must give the reason/);
	assert.match(text, /gh-with-run is githubOnly, so it has no run steps/);
	assert.equal(errors.length, 8);
});

test("invalid YAML is reported", () => {
	const { errors } = readWorkflows({ "bad.yml": "jobs: [unclosed\n" });
	assert.match(errors[0], /bad\.yml is not valid YAML/);
});

test("checkRepository reads the workflows of a repository", async () => {
	const root = mkdtempSync(join(tmpdir(), "check-ci-local-"));
	mkdirSync(join(root, WORKFLOWS_DIR), { recursive: true });
	for (const [f, t] of Object.entries(WORKFLOWS))
		writeFileSync(join(root, WORKFLOWS_DIR, f), t);
	const { errors } = await checkRepository(root, [
		local("lint", ["ci.yml#lint"]),
	]);
	assert.deepEqual(
		errors.map((e) => /job (\S+) runs/.exec(e)?.[1]),
		["test", "playwright", "only-a"],
	);
});

test("the real manifest covers the real workflows", async () => {
	const { errors, workflows } = await checkRepository();
	assert.deepEqual(errors, []);
	// The workflows the manifest is about all run on pull_request.
	const pr = workflows.filter((w) => w.pullRequest).map((w) => w.file);
	for (const f of [
		"ci.yml",
		"e2e.yml",
		"docker.yml",
		"determinism.yml",
		"codeql.yml",
	])
		assert.ok(pr.includes(f), f);
});
