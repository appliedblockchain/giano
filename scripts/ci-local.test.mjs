import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
	existsSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { trackedFiles } from "./biome-tracked.mjs";
import { JOBS } from "./ci-local.jobs.mjs";
import {
	buildEnv,
	collectNeeds,
	detectDockerHost,
	evaluatePreflight,
	formatPreflight,
	isRunnable,
	isUpstream,
	lastGreen,
	lockfileFresh,
	main,
	matchesPath,
	parseArgs,
	readStamp,
	selectJobs,
	stampPath,
	stampSatisfies,
	systemProbes,
	verify,
	versionMatches,
	writeStamp,
} from "./ci-local.mjs";

// --- helpers -------------------------------------------------------------------------------------

/** git with no global or system config, so a developer's hooks or signing cannot interfere. */
const GIT_ENV = (() => {
	const env = {
		...process.env,
		GIT_CONFIG_GLOBAL: "/dev/null",
		GIT_CONFIG_NOSYSTEM: "1",
	};
	delete env.GITHUB_ACTIONS;
	return env;
})();
function git(cwd, ...args) {
	const r = spawnSync(
		"git",
		[
			"-c",
			"user.name=Test",
			"-c",
			"user.email=test@example.com",
			"-c",
			"commit.gpgsign=false",
			...args,
		],
		{ cwd, env: GIT_ENV, encoding: "utf8" },
	);
	if (r.status !== 0) throw new Error(`git ${args.join(" ")}: ${r.stderr}`);
	return r.stdout.trim();
}

/** A repository with one commit on main, pushed to a bare origin, and a branch `feature`. */
function tempRepo() {
	const dir = mkdtempSync(join(tmpdir(), "ci-local-test-"));
	const repo = join(dir, "repo");
	const origin = join(dir, "origin.git");
	mkdirSync(repo);
	git(dir, "init", "--bare", "-b", "main", origin);
	git(repo, "init", "-b", "main");
	writeFileSync(join(repo, "README.md"), "hello\n");
	git(repo, "add", ".");
	git(repo, "commit", "-m", "init");
	git(repo, "remote", "add", "origin", origin);
	git(repo, "push", "-q", "origin", "main");
	git(repo, "checkout", "-q", "-b", "feature");
	return { dir, repo, origin };
}

function commitFile(repo, path, text, message = `change ${path}`) {
	mkdirSync(dirname(join(repo, path)), { recursive: true });
	writeFileSync(join(repo, path), text);
	git(repo, "add", path);
	git(repo, "commit", "-q", "-m", message);
}

const okProbes = (over = {}) => ({
	which: (name) => `/usr/bin/${name}`,
	version: (tool) => `${tool.name} ${tool.version ?? ""}`,
	dockerHost: () => "unix:///tmp/docker.sock",
	docker: () => ({ ok: true, version: "29.0.0" }),
	dockerLogins: () => ["dhi.io"],
	port: () => null,
	lockfiles: () => ({
		lockfile: "lockfileVersion: '9.0'\n",
		installed: "lockfileVersion: '9.0'\n",
	}),
	submodules: () => [{ state: " ", path: "lib/a" }],
	remotes: () => [
		{ name: "origin", url: "git@github.com:appliedblockchain/giano.git" },
	],
	env: () => undefined,
	...over,
});

/** Runs main() quietly in `cwd`, returning the exit code and what it printed. */
async function runMain(cwd, argv, deps = {}) {
	const out = [];
	const err = [];
	const code = await main(argv, {
		cwd,
		print: (s) => out.push(s),
		printErr: (s) => err.push(s),
		prBase: () => null,
		probes: okProbes(),
		env: { PATH: process.env.PATH, HOME: process.env.HOME },
		...deps,
	});
	return { code, out: out.join("\n"), err: err.join("\n") };
}

const node = (script) => ["node", "-e", script];
const job = (id, over = {}) => ({
	id,
	ci: [`ci.yml#${id}`],
	always: true,
	run: [{ name: id, cmd: node("") }],
	...over,
});

// --- selection -----------------------------------------------------------------------------------

test("a path ending in / matches what is under it; any other path matches only itself", () => {
	assert.ok(matchesPath("services/bundler/src/a.ts", "services/bundler/"));
	assert.ok(!matchesPath("services/bundler-x/a.ts", "services/bundler/"));
	assert.ok(matchesPath("pnpm-lock.yaml", "pnpm-lock.yaml"));
	assert.ok(!matchesPath("pnpm-lock.yaml.bak", "pnpm-lock.yaml"));
});

test("selection: always jobs, path matches, jobs without Docker first, GitHub-only never", () => {
	const jobs = [
		job("image-a", { always: false, paths: ["a/"], needs: { docker: true } }),
		job("lint"),
		job("test-a", { always: false, paths: ["a/"] }),
		job("test-b", { always: false, paths: ["b/"] }),
		{ id: "gh", ci: ["x.yml#gh"], githubOnly: "reason" },
	];
	const files = ["a/x.ts", "c/y.ts"];
	assert.deepEqual(
		selectJobs(jobs, { files }).map((s) => [s.job.id, s.reason, s.matched]),
		[
			["lint", "always", undefined],
			["test-a", "changed", ["a/x.ts"]],
			["image-a", "changed", ["a/x.ts"]],
		],
	);
});

test("selection: a full job goes by the changes since the last green run, unless --full", () => {
	const jobs = [
		job("lint"),
		job("test-a", { always: false, paths: ["a/"] }),
		job("image-a", {
			always: false,
			full: true,
			paths: ["a/"],
			needs: { docker: true },
		}),
	];
	const files = ["a/x.ts", "b/y.ts"];
	const ids = (opts) => selectJobs(jobs, opts).map((s) => s.job.id);
	// Unchanged since the green run: the image is left out, the fast jobs still go by the branch.
	assert.deepEqual(ids({ files, sinceGreen: ["b/y.ts"] }), ["lint", "test-a"]);
	assert.deepEqual(
		selectJobs(jobs, { files, sinceGreen: ["a/z.ts"] }).map((s) => [
			s.job.id,
			s.reason,
		]),
		[
			["lint", "always"],
			["test-a", "changed"],
			["image-a", "changed since the last green run"],
		],
	);
	assert.deepEqual(ids({ files, sinceGreen: [], full: true }), [
		"lint",
		"test-a",
		"image-a",
	]);
	// No green run: sinceGreen defaults to the branch's changes.
	assert.deepEqual(ids({ files }), ["lint", "test-a", "image-a"]);
});

test("the real manifest marks the image builds and E2E full, and nothing else", () => {
	const full = JOBS.filter((j) => j.full).map((j) => j.id);
	assert.ok(full.includes("e2e"));
	for (const id of full)
		assert.ok(id === "e2e" || id.startsWith("docker-"), id);
	for (const j of JOBS.filter(
		(j) => isRunnable(j) && j.id.startsWith("docker-"),
	))
		assert.ok(j.full, j.id);
});

test("the real manifest: a bundler-only change runs the always jobs, bundler and its image, not wallet-api, contracts or E2E", () => {
	const files = ["services/bundler/src/rpc.ts"];
	const ids = selectJobs(JOBS, { files }).map((s) => s.job.id);
	for (const always of JOBS.filter((j) => j.always))
		assert.ok(ids.includes(always.id), always.id);
	assert.ok(ids.includes("bundler"));
	assert.ok(ids.includes("docker-bundler"));
	for (const not of [
		"wallet-api",
		"forge",
		"generated-drift",
		"determinism",
		"e2e",
		"custom-example",
	])
		assert.ok(!ids.includes(not), not);
});

test("the real manifest: policy, security-scan and release-integrity jobs are GitHub-only, and no job has a tier", () => {
	for (const id of [
		"dockerfile-policy",
		"release-age-policy",
		"pinned-versions",
		"accepted-findings",
		"ci-gate",
		"dependency-audit",
		"secret-scan",
		"solidity-analysis",
		"determinism",
		"storage-layout",
		"terraform",
	])
		assert.ok(JOBS.find((j) => j.id === id)?.githubOnly, id);
	for (const j of JOBS) assert.equal(j.tier, undefined, j.id);
	for (const j of JOBS.filter((j) => j.always))
		assert.ok(!j.needs?.docker, `${j.id} needs Docker but always runs`);
	const steps = JOBS.flatMap((j) => j.run ?? []).map((s) => s.name);
	for (const name of [
		"Verify the DHI base signatures",
		"Scan the image (Trivy)",
		"Vulnerabilities are fixed or accepted",
	])
		assert.ok(!steps.includes(name), name);
});

// --- preflight -----------------------------------------------------------------------------------

const needsOf = (needs) => collectNeeds([{ id: "j", needs }]);
const fails = (r) => r.rows.filter((x) => x.level === "fail");

test("preflight passes when everything is there", () => {
	const r = evaluatePreflight(
		needsOf({
			tools: [{ name: "forge", version: "1.7.1", strict: true }],
			docker: true,
			logins: ["dhi.io"],
			ports: [8545],
			workspaces: ["."],
			submodules: true,
		}),
		okProbes(),
	);
	assert.ok(r.ok, formatPreflight(r));
	assert.equal(r.dockerHost, "unix:///tmp/docker.sock");
});

test("preflight: a missing tool fails with its install hint", () => {
	const r = evaluatePreflight(
		needsOf({ tools: [{ name: "gitleaks", hint: "download gitleaks" }] }),
		okProbes({ which: () => null }),
	);
	assert.equal(r.ok, false);
	assert.match(formatPreflight(r), /gitleaks: download gitleaks/);
});

test("preflight: a strict version mismatch fails, a loose one warns", () => {
	const probes = okProbes({ version: () => "forge Version: 1.8.5-stable" });
	const strict = evaluatePreflight(
		needsOf({
			tools: [
				{
					name: "forge",
					version: "1.7.1",
					strict: true,
					hint: "foundryup --install v1.7.1",
				},
			],
		}),
		probes,
	);
	assert.equal(strict.ok, false);
	assert.match(
		fails(strict)[0].detail,
		/CI pins 1\.7\.1, found: forge Version: 1\.8\.5/,
	);
	const loose = evaluatePreflight(
		needsOf({ tools: [{ name: "forge", version: "1.7.1", strict: false }] }),
		probes,
	);
	assert.equal(loose.ok, true);
	assert.equal(loose.rows[0].level, "warn");
});

test("version matching is by whole version", () => {
	assert.ok(versionMatches("anvil Version: 1.7.1-stable", "1.7.1"));
	assert.ok(versionMatches("Version: v0.76.1", "0.76.1"));
	assert.ok(!versionMatches("anvil Version: 1.7.10", "1.7.1"));
	assert.ok(!versionMatches("11.7.1", "1.7.1"));
	// Regex metacharacters in a version are literal.
	assert.ok(versionMatches("tool 1.0.0+build", "1.0.0+build"));
	assert.ok(!versionMatches("tool 1.0.00build", "1.0.0+build"));
	assert.ok(!versionMatches("tool 1x2x3", "1.2.3"));
	assert.ok(versionMatches("tool 1.2\\d", "1.2\\d"));
	assert.ok(!versionMatches("tool 1.23", "1.2\\d"));
});

test("preflight: Docker down fails with how to start OrbStack or set DOCKER_HOST", () => {
	const r = evaluatePreflight(
		needsOf({ docker: true }),
		okProbes({
			dockerHost: () => null,
			docker: () => ({ ok: false, error: "Cannot connect" }),
		}),
	);
	assert.equal(r.ok, false);
	const text = formatPreflight(r);
	assert.match(text, /OrbStack/);
	assert.match(
		text,
		/DOCKER_HOST=unix:\/\/\$HOME\/\.orbstack\/run\/docker\.sock/,
	);
});

test("preflight: a port in use names the PID and command holding it", () => {
	const r = evaluatePreflight(
		collectNeeds([{ id: "e2e", needs: { ports: [8545, 4400] } }]),
		okProbes({
			port: (p) => (p === 8545 ? { pid: 4242, command: "anvil" } : null),
		}),
	);
	assert.equal(r.ok, false);
	const [row] = fails(r);
	assert.equal(row.subject, "8545");
	assert.match(row.detail, /PID 4242 \(anvil\), needed by e2e/);
	assert.match(row.fix, /kill 4242/);
});

test("preflight: a port a container publishes points at docker", () => {
	const r = evaluatePreflight(
		needsOf({ ports: [8080] }),
		okProbes({ port: () => ({ pid: 7, command: "OrbStack Helper" }) }),
	);
	assert.match(fails(r)[0].fix, /docker ps --filter publish=8080/);
});

test("preflight: node_modules missing or stale fails with the install command", () => {
	const stale = evaluatePreflight(
		needsOf({ workspaces: ["services/custom-example"] }),
		okProbes({
			lockfiles: () => ({ lockfile: "a: 1\n", installed: "a: 2\n" }),
		}),
	);
	assert.match(fails(stale)[0].detail, /does not match/);
	assert.match(
		fails(stale)[0].fix,
		/pnpm install --frozen-lockfile \(in services\/custom-example\)/,
	);
	const missing = evaluatePreflight(
		needsOf({ workspaces: ["."] }),
		okProbes({ lockfiles: () => ({ lockfile: "a: 1\n", installed: null }) }),
	);
	assert.match(fails(missing)[0].detail, /not installed/);
});

test("lockfile freshness compares with the lockfile's last YAML document", () => {
	const lock =
		"---\nlockfileVersion: '9.0'\nimporters: {}\n\n---\nlockfileVersion: '9.0'\nsettings: {}\n";
	assert.ok(lockfileFresh(lock, "lockfileVersion: '9.0'\nsettings: {}\n"));
	assert.ok(
		!lockfileFresh(lock, "lockfileVersion: '9.0'\nsettings: { x: 1 }\n"),
	);
	assert.ok(lockfileFresh("a: 1\n", "a: 1"));
	assert.ok(!lockfileFresh("a: 1\n", null));
});

test("preflight: a missing variable fails with where it comes from, never a value", () => {
	const r = evaluatePreflight(
		needsOf({
			env: [
				{ name: "GITHUB_TOKEN", hint: "gh auth token" },
				{ name: "WITH_DEFAULT", default: "x" },
			],
		}),
		okProbes(),
	);
	assert.equal(fails(r).length, 1);
	assert.equal(fails(r)[0].subject, "GITHUB_TOKEN");
	assert.equal(fails(r)[0].fix, "gh auth token");
});

test("preflight: reads the docker logins the jobs use, not DOCKER_CONFIG's", () => {
	const home = mkdtempSync(join(tmpdir(), "ci-local-home-"));
	const other = mkdtempSync(join(tmpdir(), "ci-local-docker-"));
	mkdirSync(join(home, ".docker"));
	writeFileSync(
		join(home, ".docker", "config.json"),
		JSON.stringify({ auths: { "ghcr.io": {} } }),
	);
	writeFileSync(
		join(other, "config.json"),
		JSON.stringify({ auths: { "dhi.io": {} } }),
	);
	assert.deepEqual(
		systemProbes(home, { HOME: home, DOCKER_CONFIG: other }).dockerLogins(),
		["ghcr.io"],
	);
	assert.equal(
		buildEnv({ id: "j" }, { shellEnv: { HOME: home, DOCKER_CONFIG: other } })
			.DOCKER_CONFIG,
		undefined,
	);
});

test("preflight: a registry without a docker login fails", () => {
	const r = evaluatePreflight(
		needsOf({ logins: ["dhi.io"] }),
		okProbes({ dockerLogins: () => ["https://index.docker.io/v1/"] }),
	);
	assert.match(fails(r)[0].fix, /docker login dhi\.io/);
	const ok = evaluatePreflight(
		needsOf({ logins: ["dhi.io"] }),
		okProbes({ dockerLogins: () => ["https://dhi.io"] }),
	);
	assert.ok(ok.ok);
});

test("preflight: submodules not checked out fail with the update command", () => {
	const r = evaluatePreflight(
		needsOf({ submodules: true }),
		okProbes({
			submodules: () => [{ state: "-", path: "packages/contracts/lib/solady" }],
		}),
	);
	assert.match(formatPreflight(r), /git submodule update --init --recursive/);
});

test("preflight lists every problem at once", () => {
	const r = evaluatePreflight(
		needsOf({
			tools: [{ name: "trivy", hint: "x" }],
			docker: true,
			ports: [8545],
			workspaces: ["."],
			env: [{ name: "TOKEN", hint: "y" }],
		}),
		okProbes({
			which: () => null,
			docker: () => ({ ok: false, error: "down" }),
			port: () => ({ pid: 1, command: "anvil" }),
			lockfiles: () => ({ lockfile: "a", installed: null }),
		}),
	);
	assert.deepEqual(
		fails(r).map((x) => x.check),
		["tool", "docker", "port", "deps", "env"],
	);
});

test("isUpstream matches the repository's https, ssh and scp-like URLs only", () => {
	for (const url of [
		"git@github.com:appliedblockchain/giano.git",
		"https://github.com/appliedblockchain/giano",
		"https://github.com/appliedblockchain/giano.git/",
		"ssh://git@github.com/AppliedBlockchain/giano.git",
	])
		assert.ok(isUpstream(url), url);
	for (const url of [
		"https://github.com/someone/giano.git",
		"https://github.com/appliedblockchain/giano-x.git",
		"",
		undefined,
	])
		assert.ok(!isUpstream(url), String(url));
});

test("preflight: origin pointing at the repository passes", () => {
	const r = evaluatePreflight(needsOf({}), okProbes());
	assert.ok(r.ok, formatPreflight(r));
	assert.ok(r.rows.some((x) => x.check === "remote" && x.level === "ok"));
});

test("preflight: the repository under another remote name fails with the rename", () => {
	const only = evaluatePreflight(
		needsOf({}),
		okProbes({
			remotes: () => [
				{ name: "upstream", url: "https://github.com/appliedblockchain/giano" },
			],
		}),
	);
	assert.deepEqual(
		fails(only).map((x) => x.check),
		["remote"],
	);
	assert.match(formatPreflight(only), /git remote rename upstream origin/);

	const fork = evaluatePreflight(
		needsOf({}),
		okProbes({
			remotes: () => [
				{ name: "origin", url: "git@github.com:someone/giano.git" },
				{ name: "upstream", url: "git@github.com:appliedblockchain/giano.git" },
			],
		}),
	);
	assert.equal(fork.ok, false);
	assert.match(
		formatPreflight(fork),
		/git remote rename origin old-origin && git remote rename upstream origin/,
	);
});

test("preflight: no remote for the repository fails with how to add it", () => {
	const other = evaluatePreflight(
		needsOf({}),
		okProbes({
			remotes: () => [
				{ name: "origin", url: "git@github.com:someone/giano.git" },
			],
		}),
	);
	assert.equal(other.ok, false);
	assert.match(
		formatPreflight(other),
		/git remote add origin https:\/\/github\.com\/appliedblockchain\/giano\.git/,
	);

	const none = evaluatePreflight(needsOf({}), okProbes({ remotes: () => [] }));
	assert.equal(none.ok, false);
	assert.match(formatPreflight(none), /no remote origin/);
});

test("systemProbes reads each remote's fetch URL", () => {
	const repo = mkdtempSync(join(tmpdir(), "ci-local-remotes-"));
	spawnSync("git", ["init", "-q", repo]);
	spawnSync("git", [
		"-C",
		repo,
		"remote",
		"add",
		"origin",
		"git@github.com:appliedblockchain/giano.git",
	]);
	spawnSync("git", [
		"-C",
		repo,
		"remote",
		"add",
		"fork",
		"https://github.com/someone/giano.git",
	]);
	spawnSync("git", [
		"-C",
		repo,
		"remote",
		"set-url",
		"--push",
		"fork",
		"https://example.invalid/push.git",
	]);
	assert.deepEqual(
		systemProbes(repo, { PATH: process.env.PATH, HOME: repo })
			.remotes()
			.sort((a, b) => a.name.localeCompare(b.name)),
		[
			{ name: "fork", url: "https://github.com/someone/giano.git" },
			{ name: "origin", url: "git@github.com:appliedblockchain/giano.git" },
		],
	);
});

test("the Docker host is DOCKER_HOST, else OrbStack's socket when it exists", () => {
	assert.equal(
		detectDockerHost({ DOCKER_HOST: "tcp://x:2375", HOME: "/h" }, () => true),
		"tcp://x:2375",
	);
	assert.equal(
		detectDockerHost({ HOME: "/h" }, () => true),
		"unix:///h/.orbstack/run/docker.sock",
	);
	assert.equal(
		detectDockerHost({ HOME: "/h" }, () => false),
		null,
	);
});

// --- environment ---------------------------------------------------------------------------------

test("a job's environment holds only the base variables, CI, DOCKER_HOST and what it declares", () => {
	const env = buildEnv(
		{
			id: "j",
			needs: {
				env: [
					{ name: "GITHUB_TOKEN" },
					{ name: "RPC", default: "http://127.0.0.1:8545" },
				],
			},
			env: { IMAGE: "giano-bundler" },
		},
		{
			shellEnv: {
				PATH: "/bin",
				HOME: "/h",
				TMPDIR: "/t",
				LANG: "C",
				TERM: "xterm",
				DATABASE_URL: "postgres://stale",
				RPC_URL: "http://stale",
				GITHUB_TOKEN: "t0ken",
				NODE_OPTIONS: "--inspect",
			},
			dockerHost: "unix:///d.sock",
			runner: { RUNNER_TEMP: "/r" },
		},
	);
	assert.deepEqual(env, {
		PATH: "/bin",
		HOME: "/h",
		TMPDIR: "/t",
		LANG: "C",
		TERM: "xterm",
		DOCKER_HOST: "unix:///d.sock",
		CI: "true",
		RUNNER_TEMP: "/r",
		GITHUB_TOKEN: "t0ken",
		RPC: "http://127.0.0.1:8545",
		IMAGE: "giano-bundler",
	});
});

test("a stale variable in the shell does not reach a running job", async () => {
	const { dir, repo } = tempRepo();
	const out = join(dir, "env.json");
	const jobs = [
		job("env", {
			env: { OUT: out },
			run: [
				{
					name: "dump",
					cmd: node(
						"require('fs').writeFileSync(process.env.OUT, JSON.stringify(process.env))",
					),
				},
			],
		}),
	];
	const r = await runMain(repo, [], {
		jobs,
		env: {
			PATH: process.env.PATH,
			HOME: process.env.HOME,
			DATABASE_URL: "postgres://other-project",
		},
	});
	assert.equal(r.code, 0, r.err);
	const env = JSON.parse(readFileSync(out, "utf8"));
	assert.equal(env.DATABASE_URL, undefined);
	assert.equal(env.CI, "true");
	assert.equal(env.BASE_REF, "main");
	assert.equal(env.HEAD_SHA, git(repo, "rev-parse", "HEAD"));
	assert.equal(env.BASE_SHA, git(repo, "rev-parse", "main"));
	assert.ok(env.RUNNER_TEMP);
});

// --- runs and stamps -----------------------------------------------------------------------------

test("after a green run, a fix that does not touch an image skips its build; --full runs it", async () => {
	const { repo } = tempRepo();
	const jobs = [
		job("lint"),
		job("image-a", {
			always: false,
			full: true,
			paths: ["a/"],
			needs: { docker: true },
		}),
	];
	commitFile(repo, "a/x.txt", "a\n");
	const first = await runMain(repo, [], { jobs });
	assert.equal(first.code, 0, first.err);
	assert.match(first.out, /no green run on this branch yet/);
	assert.match(first.out, /pass\s+image-a/);
	const common = git(
		repo,
		"rev-parse",
		"--path-format=absolute",
		"--git-common-dir",
	);
	const green = git(repo, "rev-parse", "HEAD");
	assert.deepEqual(
		lastGreen(repo, common, git(repo, "merge-base", "origin/main", "HEAD")),
		{
			sha: green,
			tree: git(repo, "rev-parse", "HEAD^{tree}"),
		},
	);

	commitFile(repo, "b.txt", "fix\n");
	const fix = await runMain(repo, [], { jobs });
	assert.equal(fix.code, 0, fix.err);
	assert.match(
		fix.out,
		new RegExp(
			`since the last green run \\(${green.slice(0, 12)}\\); not run: image-a \\(--full runs them\\)`,
		),
	);
	assert.doesNotMatch(fix.out, /pass\s+image-a/);
	const stamp = readStamp(common, git(repo, "rev-parse", "HEAD^{tree}"));
	assert.equal(stamp.full, false);
	assert.equal(stamp.since, green);

	const list = await runMain(repo, ["--list"], { jobs });
	assert.match(
		list.out,
		/Not selected \(unchanged since the last green run; --full runs them\): image-a/,
	);

	const full = await runMain(repo, ["--full"], { jobs });
	assert.equal(full.code, 0, full.err);
	assert.match(full.out, /pass\s+image-a/);
	assert.equal(
		readStamp(common, git(repo, "rev-parse", "HEAD^{tree}")).full,
		true,
	);

	// A merge of main since the green run selects nothing that only main changed.
	git(repo, "switch", "-q", "main");
	commitFile(repo, "a/from-main.txt", "main\n");
	git(repo, "push", "-q", "origin", "main");
	git(repo, "switch", "-q", "feature");
	git(repo, "merge", "-q", "--no-edit", "main");
	const merged = await runMain(repo, [], { jobs });
	assert.equal(merged.code, 0, merged.err);
	assert.doesNotMatch(merged.out, /pass\s+image-a/);

	// A change under the image's paths since the green run selects it again.
	commitFile(repo, "a/y.txt", "y\n");
	const touched = await runMain(repo, [], { jobs });
	assert.match(touched.out, /pass\s+image-a/);
});

test("a passing run stamps the tree; verify accepts it, also after an amended message", async () => {
	const { repo } = tempRepo();
	commitFile(repo, "a.txt", "a\n");
	const r = await runMain(repo, [], { jobs: [job("lint")] });
	assert.equal(r.code, 0, r.err);
	const common = git(
		repo,
		"rev-parse",
		"--path-format=absolute",
		"--git-common-dir",
	);
	const tree = git(repo, "rev-parse", "HEAD^{tree}");
	const stamp = readStamp(common, tree);
	assert.equal(stamp.tier, undefined);
	assert.equal(stamp.head, git(repo, "rev-parse", "HEAD"));
	assert.equal(stamp.base, "origin/main");
	assert.equal(stamp.version, 2);
	assert.deepEqual(stamp.jobs, [{ id: "lint", status: "pass" }]);
	assert.ok(
		existsSync(
			join(common, "pr-pipeline", "ci-local", "logs", tree, "lint.log"),
		),
	);
	assert.equal(verify(repo).ok, true);

	git(repo, "commit", "-q", "--amend", "-m", "a better message");
	assert.equal(verify(repo).ok, true);

	commitFile(repo, "a.txt", "b\n");
	assert.equal(verify(repo).ok, false);
	assert.equal(verify(repo, { rev: "HEAD~1" }).ok, true);
});

test("verify on the CLI: exit codes and --json", async () => {
	const { repo } = tempRepo();
	const missing = await runMain(repo, ["verify", "--json"]);
	assert.equal(missing.code, 1);
	const m = JSON.parse(missing.out);
	assert.equal(m.missing.tree, git(repo, "rev-parse", "HEAD^{tree}"));
	const text = await runMain(repo, ["verify"]);
	assert.match(text.err, /no passing run.*Run: node scripts\/ci-local\.mjs$/);

	await runMain(repo, [], {
		jobs: [job("lint"), job("heavy", { needs: { docker: true } })],
		probes: okProbes(),
	});
	const ok = await runMain(repo, ["verify", "--json"]);
	assert.equal(ok.code, 0);
	assert.deepEqual(
		JSON.parse(ok.out).jobs.map((j) => j.id),
		["lint", "heavy"],
	);
	const bad = await runMain(repo, ["verify", "--rev", "no-such-rev"]);
	assert.equal(bad.code, 2);
});

test("a stamp from the tiered runner, or with a failed job, does not count", () => {
	const common = mkdtempSync(join(tmpdir(), "ci-local-stamp-"));
	const base = {
		tree: "t1",
		head: "h",
		base: "origin/main",
		jobs: [{ id: "a", status: "pass" }],
		at: "now",
		version: 2,
	};
	writeStamp(common, base);
	assert.ok(stampSatisfies(readStamp(common, "t1"), "t1"));
	assert.ok(!stampSatisfies(readStamp(common, "t1"), "t2"));
	assert.ok(
		!stampSatisfies({ ...base, jobs: [{ id: "a", status: "fail" }] }, "t1"),
	);
	assert.ok(!stampSatisfies({ ...base, tier: "full", version: 1 }, "t1"));
	assert.ok(existsSync(stampPath(common, "t1")));
});

test("a dirty tracked tree runs but is not stamped", async () => {
	const { repo } = tempRepo();
	writeFileSync(join(repo, "README.md"), "edited\n");
	const r = await runMain(repo, [], { jobs: [job("lint")] });
	assert.equal(r.code, 4);
	assert.match(r.err, /will NOT be stamped/);
	assert.equal(verify(repo).ok, false);
});

test("a run that started dirty is not stamped, even when the tree is clean at the end", async () => {
	const { repo } = tempRepo();
	writeFileSync(join(repo, "README.md"), "edited\n");
	// The step reverts the edit, as a `git stash` during a long run would.
	const jobs = [
		job("lint", {
			env: { F: join(repo, "README.md") },
			run: [
				{
					name: "revert",
					cmd: node("require('fs').writeFileSync(process.env.F, 'hello\\n')"),
				},
			],
		}),
	];
	const r = await runMain(repo, [], { jobs });
	assert.equal(r.code, 4);
	assert.match(r.err, /tracked tree was dirty/);
	assert.equal(verify(repo).ok, false);
});

test("a renamed file selects the jobs of its old path too", async () => {
	const { repo } = tempRepo();
	git(repo, "checkout", "-q", "main");
	commitFile(repo, "a/x.ts", "export const x = 1;\n");
	git(repo, "push", "-q", "origin", "main");
	git(repo, "checkout", "-q", "feature");
	git(repo, "merge", "-q", "--ff-only", "main");
	mkdirSync(join(repo, "b"));
	git(repo, "mv", "a/x.ts", "b/x.ts");
	git(repo, "commit", "-q", "-m", "move x");
	const r = await runMain(repo, ["--list"], {
		jobs: [job("a", { always: false, paths: ["a/"] })],
	});
	assert.equal(r.code, 0);
	assert.match(r.out, /\n\s+a\s+a\/x\.ts/);
});

test("an interrupt runs the current job's cleanup steps, stops the run and writes no stamp", async () => {
	const { dir, repo } = tempRepo();
	const cleaned = join(dir, "cleaned");
	const second = join(dir, "second-ran");
	const jobs = [
		job("e2e", {
			env: { C: cleaned },
			// The step interrupts the runner (its parent), as Ctrl-C would, then waits to be ended.
			run: [
				{
					name: "stack",
					cmd: node(
						"process.kill(process.ppid, 'SIGINT'); setTimeout(() => {}, 30000)",
					),
				},
			],
			after: [
				{
					name: "down",
					cmd: node("require('fs').writeFileSync(process.env.C, '')"),
				},
			],
		}),
		job("second", {
			env: { M: second },
			run: [
				{
					name: "touch",
					cmd: node("require('fs').writeFileSync(process.env.M, '')"),
				},
			],
		}),
	];
	const r = await runMain(repo, [], { jobs });
	assert.equal(r.code, 130);
	assert.match(r.err, /interrupted\. No stamp written/);
	assert.equal(existsSync(cleaned), true, "the after step ran");
	assert.equal(existsSync(second), false, "the next job did not start");
	assert.equal(verify(repo).ok, false);
});

test("untracked files under the selected paths are warned about, and the run is still stamped", async () => {
	const { repo } = tempRepo();
	writeFileSync(join(repo, "scratch.txt"), "x\n");
	const r = await runMain(repo, [], { jobs: [job("lint")] });
	assert.equal(r.code, 0);
	assert.match(r.err, /untracked files.*\n {2}scratch\.txt/);
});

test("a failing job names itself and its log, stops the run and writes no stamp", async () => {
	const { dir, repo } = tempRepo();
	const marker = join(dir, "second-ran");
	const jobs = [
		job("lint", {
			run: [
				{
					name: "biome",
					cmd: node("console.log('lint error in a.ts'); process.exit(1)"),
				},
			],
		}),
		job("second", {
			env: { M: marker },
			run: [
				{
					name: "touch",
					cmd: node("require('fs').writeFileSync(process.env.M,'')"),
				},
			],
		}),
	];
	const r = await runMain(repo, [], { jobs });
	assert.equal(r.code, 1);
	assert.match(r.out, /FAIL\s+lint .*step "biome", log: .*lint\.log/);
	assert.match(r.out, /lint error in a\.ts/);
	assert.match(r.err, /lint failed\. No stamp written/);
	assert.equal(existsSync(marker), false);
	assert.equal(verify(repo).ok, false);

	const kept = await runMain(repo, ["--keep-going"], { jobs });
	assert.equal(kept.code, 1);
	assert.equal(existsSync(marker), true);
});

test("a failed preflight runs nothing, writes no stamp and exits 3", async () => {
	const { dir, repo } = tempRepo();
	const marker = join(dir, "ran");
	const jobs = [
		job("e2e", {
			needs: { ports: [8545] },
			env: { M: marker },
			run: [
				{
					name: "touch",
					cmd: node("require('fs').writeFileSync(process.env.M,'')"),
				},
			],
		}),
	];
	const r = await runMain(repo, [], {
		jobs,
		probes: okProbes({ port: () => ({ pid: 99, command: "anvil" }) }),
	});
	assert.equal(r.code, 3);
	assert.match(r.out, /port 8545\s+in use by PID 99 \(anvil\)/);
	assert.match(r.err, /Nothing ran, no stamp written/);
	assert.equal(existsSync(marker), false);
	assert.equal(verify(repo).ok, false);
	assert.equal((await runMain(repo, ["--preflight"], { jobs })).code, 0);
});

test("--jobs N runs the jobs without Docker in parallel", async () => {
	const { dir, repo } = tempRepo();
	// Each job marks that it started, then waits for all three marks: it passes only when the
	// three run at the same time, so a serial run fails the first job (no timing assumptions).
	const meet = node(`
		const fs = require("fs"), path = require("path");
		fs.writeFileSync(path.join(process.env.D, process.env.ID), "");
		const until = Date.now() + 15000;
		const wait = () => fs.readdirSync(process.env.D).length >= 3 ? process.exit(0)
			: Date.now() > until ? process.exit(1) : setTimeout(wait, 20);
		wait();`);
	const meetDir = join(dir, "meet");
	mkdirSync(meetDir);
	const jobs = ["a", "b", "c"].map((id) =>
		job(id, { env: { D: meetDir, ID: id }, run: [{ name: id, cmd: meet }] }),
	);
	const r = await runMain(repo, ["--jobs", "3"], { jobs });
	assert.equal(r.code, 0, r.err);
});

test("--jobs N runs an exclusive job alone, after the parallel ones", async () => {
	const { dir, repo } = tempRepo();
	// Each job records how many jobs are running while it runs; an exclusive one must see only itself.
	const runningDir = join(dir, "running");
	mkdirSync(runningDir);
	const record = node(`
		const fs = require("fs"), path = require("path");
		const me = path.join(process.env.D, process.env.ID);
		fs.writeFileSync(me, "");
		setTimeout(() => {
			fs.appendFileSync(process.env.OUT, process.env.ID + " " + fs.readdirSync(process.env.D).length + "\\n");
			fs.rmSync(me);
		}, 300);`);
	const out = join(dir, "out.txt");
	const jobs = [
		job("a", {
			env: { D: runningDir, ID: "a", OUT: out },
			run: [{ name: "a", cmd: record }],
		}),
		job("x", {
			exclusive: true,
			env: { D: runningDir, ID: "x", OUT: out },
			run: [{ name: "x", cmd: record }],
		}),
		job("b", {
			env: { D: runningDir, ID: "b", OUT: out },
			run: [{ name: "b", cmd: record }],
		}),
	];
	const r = await runMain(repo, ["--jobs", "3"], { jobs });
	assert.equal(r.code, 0, r.err);
	const lines = readFileSync(out, "utf8").trim().split("\n");
	assert.equal(lines.at(-1), "x 1", lines.join("; "));
});

test("biome-tracked lints only tracked files that exist, without submodules", () => {
	const ls = [
		"100644 aaa 0\ta.ts",
		"160000 bbb 0\tvendor/sub",
		"100644 ccc 0\tdeleted.ts",
		"100644 ddd 1\tconflict.ts",
		"100644 eee 2\tconflict.ts",
		"",
	].join("\0");
	assert.deepEqual(
		trackedFiles(ls, (f) => f !== "deleted.ts"),
		["a.ts", "conflict.ts"],
	);
});

test("a background process a step leaves behind is ended with the step", async () => {
	const { dir, repo } = tempRepo();
	const pidFile = join(dir, "pid");
	const jobs = [
		job("bg", {
			env: { P: pidFile },
			run: [{ name: "bg", cmd: ["bash", "-c", 'sleep 30 & echo $! > "$P"'] }],
		}),
	];
	assert.equal((await runMain(repo, [], { jobs })).code, 0);
	const pid = Number(readFileSync(pidFile, "utf8"));
	await new Promise((r) => setTimeout(r, 200));
	assert.throws(() => process.kill(pid, 0), /ESRCH/);
});

test("--list shows the selection and why", async () => {
	const { repo } = tempRepo();
	commitFile(repo, "b/x.ts", "x\n");
	const r = await runMain(repo, ["--list"], {
		jobs: [
			job("lint"),
			job("b", { always: false, paths: ["b/"] }),
			job("c", { always: false, paths: ["c/"] }),
			{ id: "gh", ci: ["x#y"], githubOnly: "why" },
		],
	});
	assert.equal(r.code, 0);
	assert.match(r.out, /\n\s+lint\s+always/);
	assert.match(r.out, /\n\s+b\s+b\/x\.ts/);
	assert.match(r.out, /Not selected.*: c/);
	assert.match(r.out, /gh\s+why/);
});

test("arguments", () => {
	assert.deepEqual(parseArgs(["verify", "--rev", "abc", "--json"]), {
		command: "verify",
		base: null,
		rev: "abc",
		parallel: 1,
		keepGoing: false,
		verbose: false,
		json: true,
		full: false,
	});
	assert.equal(parseArgs(["--full"]).full, true);
	assert.equal(parseArgs(["--list", "--full"]).full, true);
	assert.throws(() => parseArgs(["verify", "--full"]), /--full is for a run/);
	assert.throws(() => parseArgs(["--tier", "full"]), /--tier is gone/);
	assert.throws(() => parseArgs(["--tier=quick"]), /--tier is gone/);
	assert.throws(() => parseArgs(["--jobs", "0"]), /positive/);
	assert.throws(() => parseArgs(["--json"]), /verify/);
});
