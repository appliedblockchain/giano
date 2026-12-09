#!/usr/bin/env node
// Local CI runner (openspec: local-ci, pr-pipeline-guardrails design D1–D3).
//
//   node scripts/ci-local.mjs [--base <branch>] [--full] [--jobs N] [--keep-going] [--verbose]
//   node scripts/ci-local.mjs --list [--base <branch>]
//   node scripts/ci-local.mjs --preflight [--base <branch>]
//   node scripts/ci-local.mjs verify [--rev <rev>] [--json]
//
// Runs, before a push, the GitHub CI jobs that the branch's changes touch, with the commands the CI
// jobs run (scripts/ci-local.jobs.mjs). A job is selected when it is `always`, or when a file
// changed since the merge base with origin/<base> matches one of its paths. <base> is --base, else
// the open PR's base branch (`gh pr view`), else main. There are no tiers: local CI runs only the
// checks that catch bugs and broken builds (lint, types, builds, tests, images, E2E); policy,
// security-scan and release-integrity checks run on GitHub (openspec slim-local-ci).
//
// The `full` jobs (image builds and E2E, the slow ones) are selected by the files changed since the
// last green run on this branch (the nearest first-parent commit since the merge base whose tree
// has a passing stamp, or the merge base when there is none) that the branch itself changes, so a
// merge of the base brings none. A fix pushed after a green run then rebuilds no image it does
// not touch. --full selects them by the branch's changes, like the rest.
//
// Before any job runs, the preflight checks what the selected jobs need (tools and their pinned
// versions, a reachable Docker, registry logins, free ports, node_modules matching the lockfile,
// submodules, declared variables) and lists every problem with its fix. Jobs run one after another
// (jobs without Docker first, --jobs N at a time, then the `exclusive` ones and the Docker jobs one
// by one), each step with a minimal environment, and the
// first failure stops the run unless --keep-going. Logs go to
// <git-common-dir>/pr-pipeline/ci-local/logs/<tree>/<job>.log.
//
// A passing run on a clean tracked tree writes the stamp
// <git-common-dir>/pr-pipeline/ci-local/<tree>.json, keyed by HEAD's tree, so amending a message
// keeps it. `verify` exits 0 when the revision's tree has a passing stamp, and 1 otherwise; a stamp
// from the earlier tiered runner (version 1) does not count. `/pr-pipeline status` and `publish-local-ci` use it.
//
// Exit codes: 0 passed (and stamped), 1 a job failed (or verify found no stamp), 2 usage or git
// error, 3 the preflight failed (nothing ran), 4 the jobs passed but no stamp was written because
// the tracked tree was dirty or HEAD moved during the run, 130 interrupted (after the current
// job's cleanup steps ran).
//
// Dependency-free, so it runs before `pnpm install`.

import { spawn, spawnSync } from "node:child_process";
import {
	closeSync,
	existsSync,
	mkdirSync,
	mkdtempSync,
	openSync,
	readFileSync,
	renameSync,
	rmSync,
	writeFileSync,
	writeSync,
} from "node:fs";
import { arch, homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const STAMP_VERSION = 2;
/** The variables a job gets from the developer's shell, whatever it declares. */
export const BASE_ENV = ["PATH", "HOME", "TMPDIR", "LANG", "TERM"];
export const ORBSTACK_SOCKET = join(".orbstack", "run", "docker.sock");
const DOCKER_TIMEOUT_MS = 10_000;

const SCRIPT = "node scripts/ci-local.mjs";
/** The repository CI runs for. Jobs and the base comparison read `origin/<base>`, as GitHub's checkout names it. */
export const UPSTREAM = "appliedblockchain/giano";
export const UPSTREAM_URL = `https://github.com/${UPSTREAM}.git`;

/** Whether a remote URL (https, ssh or scp-like) points at UPSTREAM on GitHub. */
export const isUpstream = (url) =>
	/github\.com[:/]appliedblockchain\/giano(\.git)?\/?$/i.test(url ?? "");

// --- git -----------------------------------------------------------------------------------------

/** Runs git and returns trimmed stdout; throws with git's stderr on failure. */
export function git(cwd, args) {
	const r = spawnSync("git", args, { cwd, encoding: "utf8" });
	if (r.error) throw r.error;
	if (r.status !== 0)
		throw new Error(`git ${args.join(" ")}: ${(r.stderr || "").trim()}`);
	return r.stdout.trim();
}
const tryGit = (cwd, args) => {
	try {
		return git(cwd, args);
	} catch {
		return null;
	}
};

export const repoRoot = (cwd) => git(cwd, ["rev-parse", "--show-toplevel"]);
export const commonDir = (cwd) =>
	git(cwd, ["rev-parse", "--path-format=absolute", "--git-common-dir"]);
export const treeOf = (cwd, rev = "HEAD") =>
	git(cwd, ["rev-parse", "--verify", `${rev}^{tree}`]);

/** Tracked files with uncommitted changes, staged or not. */
export const dirtyTracked = (cwd) =>
	git(cwd, ["status", "--porcelain", "--untracked-files=no"])
		.split("\n")
		.filter(Boolean);
/** Untracked files that are not ignored. */
export const untrackedFiles = (cwd) =>
	git(cwd, ["ls-files", "--others", "--exclude-standard"])
		.split("\n")
		.filter(Boolean);

/** The PR's base branch through `gh`, or null when there is no PR or no `gh`. */
function prBase(cwd) {
	const r = spawnSync(
		"gh",
		["pr", "view", "--json", "baseRefName", "-q", ".baseRefName"],
		{ cwd, encoding: "utf8", timeout: 15_000 },
	);
	return r.status === 0 && r.stdout.trim() ? r.stdout.trim() : null;
}

/**
 * The base branch, its merge base with HEAD and the files changed since. The base is `explicit`,
 * else the open PR's base branch, else main. origin/<base> is preferred over a local <base>.
 */
export function changedFiles(cwd, explicit, lookupPr = prBase) {
	const base = explicit || lookupPr(cwd) || "main";
	const ref = [`origin/${base}`, base].find((r) =>
		tryGit(cwd, ["rev-parse", "--verify", "--quiet", `${r}^{commit}`]),
	);
	if (!ref)
		throw new Error(
			`neither origin/${base} nor ${base} exists; run \`git fetch origin ${base}\` or pass --base`,
		);
	const mergeBase = git(cwd, ["merge-base", ref, "HEAD"]);
	// --no-renames: a moved file lists its old path too, so the job that lost it is selected.
	const files = git(cwd, [
		"diff",
		"--no-renames",
		"--name-only",
		mergeBase,
		"HEAD",
	])
		.split("\n")
		.filter(Boolean);
	return { base, ref, mergeBase, files };
}

// --- Selection -----------------------------------------------------------------------------------

/** A path ending in "/" matches everything under it; any other path matches only itself. */
export const matchesPath = (file, path) =>
	path.endsWith("/") ? file.startsWith(path) : file === path;

export const isRunnable = (job) => !job.githubOnly;

/** Whether a job needs Docker: such jobs run last, one at a time. */
export const usesDocker = (job) => !!job.needs?.docker;

/**
 * The jobs that the changed files select, jobs without Docker first, each group in manifest order,
 * each with why it was selected: "always", or the changed files that match its paths.
 */
export function selectJobs(
	jobs,
	{ files = [], sinceGreen = files, full = false } = {},
) {
	const selected = [];
	for (const docker of [false, true])
		for (const job of jobs.filter(
			(j) => isRunnable(j) && usesDocker(j) === docker,
		)) {
			if (job.always) {
				selected.push({ job, reason: "always" });
				continue;
			}
			const byGreen = job.full && !full;
			const matched = (byGreen ? sinceGreen : files).filter((f) =>
				(job.paths ?? []).some((p) => matchesPath(f, p)),
			);
			if (matched.length > 0)
				selected.push({
					job,
					reason: byGreen ? "changed since the last green run" : "changed",
					matched,
				});
		}
	return selected;
}

// --- Preflight -----------------------------------------------------------------------------------

/** Every need of the selected jobs, merged: a tool is strict when any job needs it strict. */
export function collectNeeds(jobs) {
	const tools = new Map();
	const needs = {
		tools: [],
		docker: false,
		logins: new Set(),
		ports: new Map(),
		workspaces: new Set(),
		submodules: false,
		env: new Map(),
	};
	for (const job of jobs) {
		const n = job.needs ?? {};
		for (const t of n.tools ?? []) {
			const had = tools.get(t.name);
			tools.set(t.name, had ? { ...had, strict: had.strict || t.strict } : t);
		}
		if (n.docker) needs.docker = true;
		for (const r of n.logins ?? []) needs.logins.add(r);
		for (const p of n.ports ?? [])
			needs.ports.set(p, [...(needs.ports.get(p) ?? []), job.id]);
		for (const w of n.workspaces ?? []) needs.workspaces.add(w);
		if (n.submodules) needs.submodules = true;
		for (const e of n.env ?? [])
			if (!needs.env.has(e.name)) needs.env.set(e.name, e);
	}
	needs.tools = [...tools.values()];
	return needs;
}

/** True when `output` names `version` as a whole version (1.7.1 is not 1.7.10 or 11.7.1). */
export function versionMatches(output, version) {
	const v = version.replace(/^v/, "").replace(/[\\^$.*+?()[\]{}|]/g, "\\$&");
	return new RegExp(`(^|[^0-9.])v?${v}(?![0-9])`).test(output);
}

/**
 * True when node_modules/.pnpm/lock.yaml is what `pnpm install --frozen-lockfile` writes for this
 * pnpm-lock.yaml: the lockfile itself, or, when pnpm keeps its own environment in a first YAML
 * document, the lockfile's last document.
 */
export function lockfileFresh(lockfile, installed) {
	if (installed == null) return false;
	const norm = (s) => s.replace(/\r\n/g, "\n").trim();
	const want = norm(installed);
	if (norm(lockfile) === want) return true;
	return lockfile
		.split(/^---[ \t]*$/m)
		.map(norm)
		.some((doc) => doc === want);
}

/** DOCKER_HOST from the shell, else OrbStack's socket when it exists, else null (Docker's default). */
export function detectDockerHost(shellEnv, exists = existsSync) {
	if (shellEnv.DOCKER_HOST) return shellEnv.DOCKER_HOST;
	const home = shellEnv.HOME || homedir();
	const socket = join(home, ORBSTACK_SOCKET);
	return exists(socket) ? `unix://${socket}` : null;
}

/** The probes the preflight reads the machine through. Tests replace them. */
export function systemProbes(root, shellEnv = process.env) {
	const env = { PATH: shellEnv.PATH ?? "", HOME: shellEnv.HOME ?? homedir() };
	return {
		which(name) {
			const r = spawnSync("sh", ["-c", 'command -v "$1"', "sh", name], {
				env,
				encoding: "utf8",
			});
			return r.status === 0 ? r.stdout.trim() : null;
		},
		version(tool) {
			const r = spawnSync(tool.name, tool.versionArgs ?? ["--version"], {
				env,
				encoding: "utf8",
				timeout: 15_000,
			});
			return `${r.stdout ?? ""}${r.stderr ?? ""}`.trim();
		},
		dockerHost: () => detectDockerHost(shellEnv),
		docker(host) {
			const r = spawnSync(
				"docker",
				["info", "--format", "{{.ServerVersion}}"],
				{
					env: { ...env, ...(host ? { DOCKER_HOST: host } : {}) },
					encoding: "utf8",
					timeout: DOCKER_TIMEOUT_MS,
				},
			);
			if (r.status === 0) return { ok: true, version: r.stdout.trim() };
			return {
				ok: false,
				error:
					r.error?.code === "ETIMEDOUT"
						? `no answer within ${DOCKER_TIMEOUT_MS / 1000} s`
						: (r.stderr || r.error?.message || "docker info failed")
								.trim()
								.split("\n")[0],
			};
		},
		dockerLogins() {
			// The config the jobs' docker reads: they get HOME but not DOCKER_CONFIG (buildEnv).
			const dir = join(env.HOME, ".docker");
			try {
				const config = JSON.parse(
					readFileSync(join(dir, "config.json"), "utf8"),
				);
				return [
					...Object.keys(config.auths ?? {}),
					...Object.keys(config.credHelpers ?? {}),
				];
			} catch {
				return [];
			}
		},
		port(port) {
			const r = spawnSync(
				"lsof",
				["-nP", `-iTCP:${port}`, "-sTCP:LISTEN", "-Fpc"],
				{ env, encoding: "utf8" },
			);
			if (r.error) return portByBind(port, env);
			const pid = /^p(\d+)$/m.exec(r.stdout)?.[1];
			const command = /^c(.*)$/m.exec(r.stdout)?.[1];
			if (pid) return { pid: Number(pid), command };
			// lsof shows only this user's processes; a bind finds another user's listener.
			return portByBind(port, env);
		},
		lockfiles(workspace) {
			const read = (p) => {
				try {
					return readFileSync(join(root, workspace, p), "utf8");
				} catch {
					return null;
				}
			};
			return {
				lockfile: read("pnpm-lock.yaml"),
				installed: read("node_modules/.pnpm/lock.yaml"),
			};
		},
		submodules() {
			const out = tryGit(root, ["submodule", "status", "--recursive"]) ?? "";
			return out
				.split("\n")
				.filter(Boolean)
				.map((l) => ({ state: l[0], path: l.slice(1).trim().split(/\s+/)[1] }));
		},
		remotes() {
			const out = tryGit(root, ["remote", "-v"]) ?? "";
			const seen = new Map();
			for (const l of out.split("\n")) {
				const m = /^(\S+)\s+(\S+)\s+\(fetch\)$/.exec(l);
				if (m && !seen.has(m[1])) seen.set(m[1], m[2]);
			}
			return [...seen].map(([name, url]) => ({ name, url }));
		},
		env: (name) => shellEnv[name],
	};
}

/** A listener found by failing to bind the port on 127.0.0.1, or null when it binds. */
function portByBind(port, env) {
	const r = spawnSync(
		process.execPath,
		[
			"-e",
			`const s=require("node:net").createServer();s.once("error",e=>{console.log(e.code);process.exit(0)});s.listen(${port},"127.0.0.1",()=>s.close(()=>console.log("free")))`,
		],
		{ env, encoding: "utf8", timeout: 5000 },
	);
	return r.stdout.trim() === "EADDRINUSE"
		? { pid: null, command: "a process of another user" }
		: null;
}

/**
 * Checks the merged needs against the probes. Returns one row per check, each
 * `{ check, subject, level: "ok" | "warn" | "fail", detail, fix? }`, and the Docker host to use.
 */
export function evaluatePreflight(needs, probes) {
	const rows = [];
	const ok = (check, subject, detail = "") =>
		rows.push({ check, subject, level: "ok", detail });
	const warn = (check, subject, detail, fix) =>
		rows.push({ check, subject, level: "warn", detail, fix });
	const fail = (check, subject, detail, fix) =>
		rows.push({ check, subject, level: "fail", detail, fix });

	for (const tool of needs.tools) {
		const path = probes.which(tool.name);
		if (!path) {
			fail("tool", tool.name, "not found on PATH", tool.hint);
			continue;
		}
		if (!tool.version) {
			ok("tool", tool.name, path);
			continue;
		}
		const out = probes.version(tool);
		if (versionMatches(out, tool.version))
			ok("tool", tool.name, `${tool.version}`);
		else {
			const found = out.split("\n")[0] || "unknown version";
			const detail = `CI pins ${tool.version}, found: ${found}`;
			if (tool.strict) fail("tool", tool.name, detail, tool.hint);
			else warn("tool", tool.name, detail, tool.hint);
		}
	}

	const dockerHost = probes.dockerHost();
	if (needs.docker) {
		const r = probes.docker(dockerHost);
		const where = dockerHost ?? "the default socket";
		if (r.ok) ok("docker", where, `server ${r.version}`);
		else
			fail(
				"docker",
				where,
				`Docker does not answer: ${r.error}`,
				dockerHost
					? "start OrbStack (open -a OrbStack), or point DOCKER_HOST at a running daemon"
					: `start OrbStack (open -a OrbStack), or export DOCKER_HOST=unix://$HOME/${ORBSTACK_SOCKET}`,
			);
	}

	if (needs.logins.size > 0) {
		const have = probes
			.dockerLogins()
			.map((r) => r.replace(/^https?:\/\//, "").replace(/\/.*$/, ""));
		for (const registry of needs.logins) {
			if (have.includes(registry)) ok("login", registry, "credentials stored");
			else
				fail(
					"login",
					registry,
					"no docker login",
					`docker login ${registry} (Docker Hub username and an access token; dhi.io refuses anonymous pulls)`,
				);
		}
	}

	for (const [port, jobs] of needs.ports) {
		const holder = probes.port(port);
		if (!holder) {
			ok("port", String(port), "free");
			continue;
		}
		const who = holder.pid
			? `PID ${holder.pid} (${holder.command ?? "unknown"})`
			: holder.command;
		const docker = /orbstack|docker|com\.docke|vpnkit/i.test(
			holder.command ?? "",
		);
		fail(
			"port",
			String(port),
			`in use by ${who}, needed by ${jobs.join(", ")}`,
			docker
				? `a container publishes it (docker ps --filter publish=${port}): stop its stack, e.g. docker compose -f deploy/docker-compose.e2e.yml down`
				: holder.pid
					? `stop it: kill ${holder.pid}`
					: `find and stop it: sudo lsof -nP -iTCP:${port} -sTCP:LISTEN`,
		);
	}

	for (const ws of needs.workspaces) {
		const { lockfile, installed } = probes.lockfiles(ws);
		const fix = `pnpm install --frozen-lockfile${ws === "." ? "" : ` (in ${ws})`}`;
		if (lockfile == null)
			fail("deps", ws, "no pnpm-lock.yaml", "check out the workspace");
		else if (installed == null) fail("deps", ws, "not installed", fix);
		else if (!lockfileFresh(lockfile, installed))
			fail("deps", ws, "node_modules does not match pnpm-lock.yaml", fix);
		else ok("deps", ws, "node_modules matches pnpm-lock.yaml");
	}

	if (needs.submodules) {
		const subs = probes.submodules();
		const missing = subs.filter((s) => s.state === "-").map((s) => s.path);
		const moved = subs.filter((s) => s.state === "+").map((s) => s.path);
		const fix = "git submodule update --init --recursive";
		if (missing.length > 0)
			fail(
				"submodules",
				`${missing.length} of ${subs.length}`,
				`not checked out: ${missing.join(", ")}`,
				fix,
			);
		if (moved.length > 0)
			fail(
				"submodules",
				`${moved.length} of ${subs.length}`,
				`not at the recorded commit: ${moved.join(", ")}`,
				fix,
			);
		if (missing.length === 0 && moved.length === 0)
			ok("submodules", "all", "checked out at the recorded commits");
	}

	for (const [name, e] of needs.env) {
		if (probes.env(name) !== undefined) ok("env", name, "set");
		else if (e.default !== undefined)
			ok("env", name, "default from the manifest");
		else fail("env", name, "not set", e.hint);
	}

	// Every run compares against origin/<base>, and some jobs read origin/$BASE_REF: origin must be
	// the repository CI runs for, as it is in GitHub's checkout.
	const remotes = probes.remotes();
	const origin = remotes.find((r) => r.name === "origin");
	const upstream = remotes.find((r) => isUpstream(r.url));
	if (origin && isUpstream(origin.url)) ok("remote", "origin", UPSTREAM);
	else if (upstream)
		fail(
			"remote",
			"origin",
			origin
				? `origin is ${origin.url}; ${UPSTREAM} is the remote ${upstream.name}`
				: `no remote origin; ${UPSTREAM} is the remote ${upstream.name}`,
			origin
				? `git remote rename origin old-origin && git remote rename ${upstream.name} origin`
				: `git remote rename ${upstream.name} origin`,
		);
	else if (origin)
		fail(
			"remote",
			"origin",
			`origin is ${origin.url}, not ${UPSTREAM}`,
			`git remote rename origin old-origin && git remote add origin ${UPSTREAM_URL} && git fetch origin`,
		);
	else
		fail(
			"remote",
			"origin",
			"no remote origin",
			`git remote add origin ${UPSTREAM_URL} && git fetch origin`,
		);

	return { rows, dockerHost, ok: !rows.some((r) => r.level === "fail") };
}

/** The preflight as a table, then every problem with its fix. */
export function formatPreflight({ rows }) {
	const mark = { ok: "ok  ", warn: "warn", fail: "FAIL" };
	const width = Math.max(
		0,
		...rows.map((r) => Math.min(40, `${r.check} ${r.subject}`.length)),
	);
	const lines = rows.map(
		(r) =>
			`  ${mark[r.level]}  ${`${r.check} ${r.subject}`.padEnd(width)}  ${r.detail}`,
	);
	const problems = rows.filter((r) => r.level !== "ok" && r.fix);
	if (problems.length > 0) {
		lines.push("", "Fixes:");
		for (const p of problems)
			lines.push(
				`  ${p.level === "fail" ? "-" : "~"} ${p.check} ${p.subject}: ${p.fix}`,
			);
	}
	return lines.join("\n");
}

// --- Environment ---------------------------------------------------------------------------------

/**
 * A step's environment: the base variables from the shell, the detected DOCKER_HOST, CI=true, the
 * runner's own variables, the job's declared `needs.env` (from the shell, or the manifest's
 * default), and its fixed `env`. Nothing else from the shell.
 */
export function buildEnv(
	job,
	{ shellEnv = {}, dockerHost = null, runner = {} } = {},
) {
	const env = {};
	for (const k of BASE_ENV) if (shellEnv[k] !== undefined) env[k] = shellEnv[k];
	if (dockerHost) env.DOCKER_HOST = dockerHost;
	env.CI = "true";
	Object.assign(env, runner);
	for (const e of job.needs?.env ?? []) {
		const v = shellEnv[e.name] ?? e.default;
		if (v !== undefined) env[e.name] = v;
	}
	Object.assign(env, job.env ?? {});
	return env;
}

export const nativeArch = (a = arch()) =>
	a === "x64" ? "amd64" : a === "arm64" ? "arm64" : a;

// --- Stamps --------------------------------------------------------------------------------------

export const ciLocalDir = (common) => join(common, "pr-pipeline", "ci-local");
export const stampPath = (common, tree) =>
	join(ciLocalDir(common), `${tree}.json`);
export const logDir = (common, tree) => join(ciLocalDir(common), "logs", tree);

export function readStamp(common, tree) {
	try {
		return JSON.parse(readFileSync(stampPath(common, tree), "utf8"));
	} catch {
		return null;
	}
}

/** True when the stamp is a passing run for `tree`, written by this runner (not a tiered one). */
export function stampSatisfies(stamp, tree) {
	return (
		stamp != null &&
		stamp.version === STAMP_VERSION &&
		(tree === undefined || stamp.tree === tree) &&
		Array.isArray(stamp.jobs) &&
		stamp.jobs.every((j) => j.status === "pass")
	);
}

/**
 * The last green run on this branch: the nearest first-parent commit after `mergeBase` (HEAD
 * included) whose tree has a passing stamp, as `{ sha, tree }`, or null.
 */
export function lastGreen(cwd, common, mergeBase) {
	const log =
		tryGit(cwd, [
			"log",
			"--first-parent",
			"--format=%H %T",
			`${mergeBase}..HEAD`,
		]) ?? "";
	for (const line of log.split("\n").filter(Boolean)) {
		const [sha, tree] = line.split(" ");
		if (stampSatisfies(readStamp(common, tree), tree)) return { sha, tree };
	}
	return null;
}

/** Writes the stamp, replacing any earlier one for the tree. Returns it. */
export function writeStamp(common, stamp) {
	const file = stampPath(common, stamp.tree);
	mkdirSync(dirname(file), { recursive: true });
	const tmp = `${file}.${process.pid}.tmp`;
	writeFileSync(tmp, `${JSON.stringify(stamp, null, 2)}\n`);
	renameSync(tmp, file);
	return stamp;
}

/**
 * Whether `rev`'s tree has a passing stamp. Returns `{ ok, rev, tree, stamp }`, or
 * `{ ok: false, error }` when the revision does not resolve.
 */
export function verify(cwd, { rev = "HEAD" } = {}) {
	let tree;
	let common;
	try {
		tree = treeOf(cwd, rev);
		common = commonDir(cwd);
	} catch (err) {
		return { ok: false, rev, error: err.message };
	}
	const stamp = readStamp(common, tree);
	return { ok: stampSatisfies(stamp, tree), rev, tree, stamp };
}

// --- Running -------------------------------------------------------------------------------------

const live = new Set();
const killGroup = (child) => {
	try {
		process.kill(-child.pid, "SIGTERM");
	} catch {
		// already gone
	}
};

/** Runs one step in its own process group, writing its output to `log`. Resolves to the exit code. */
function runStep(step, { root, env, log, verbose }) {
	return new Promise((resolvePromise) => {
		const cwd = join(root, step.cwd ?? ".");
		writeSync(
			log,
			`\n$ ${step.name}\n$ (${step.cwd ?? "."}) ${step.cmd.join(" ")}\n`,
		);
		let child;
		try {
			child = spawn(step.cmd[0], step.cmd.slice(1), {
				cwd,
				env,
				detached: true,
				stdio: ["ignore", "pipe", "pipe"],
			});
		} catch (err) {
			writeSync(log, `${err.message}\n`);
			resolvePromise(127);
			return;
		}
		live.add(child);
		const out = (chunk) => {
			writeSync(log, chunk);
			if (verbose) process.stdout.write(chunk);
		};
		child.stdout.on("data", out);
		child.stderr.on("data", out);
		child.on("error", (err) => {
			writeSync(log, `${err.message}\n`);
		});
		// A background process the step started (`anvil &`) is in its group: end it with the step.
		// On `exit`, not `close`: a background process holding the output pipe delays `close`.
		child.on("exit", () => killGroup(child));
		child.on("close", (code, signal) => {
			live.delete(child);
			killGroup(child);
			resolvePromise(code ?? (signal ? 128 : 1));
		});
	});
}

/** Runs a job's steps, then its `after` steps whatever happened. Resolves to its result. */
async function runJob(job, ctx) {
	const started = Date.now();
	const logPath = join(ctx.logs, `${job.id}.log`);
	mkdirSync(ctx.logs, { recursive: true });
	const log = openSync(logPath, "w");
	const temp = mkdtempSync(join(tmpdir(), `ci-local-${job.id}-`));
	const env = buildEnv(job, {
		shellEnv: ctx.shellEnv,
		dockerHost: ctx.dockerHost,
		runner: { ...ctx.runnerEnv, RUNNER_TEMP: temp },
	});
	let status = "pass";
	let failedStep = null;
	try {
		for (const step of job.run) {
			if (ctx.cancelled()) {
				status = "cancelled";
				break;
			}
			const code = await runStep(step, { ...ctx, env, log });
			if (code !== 0 && ctx.interrupted?.()) {
				status = "cancelled"; // ended by the interrupt, not a failure of its own
				break;
			}
			if (code !== 0) {
				status = "fail";
				failedStep = step.name;
				writeSync(log, `\n[ci-local] step "${step.name}" exited ${code}\n`);
				break;
			}
		}
		for (const step of job.after ?? []) {
			const code = await runStep(step, { ...ctx, env, log });
			if (code !== 0)
				writeSync(
					log,
					`\n[ci-local] cleanup step "${step.name}" exited ${code}\n`,
				);
		}
	} finally {
		closeSync(log);
		if (status === "pass") rmSync(temp, { recursive: true, force: true });
	}
	return {
		id: job.id,
		status,
		failedStep,
		log: logPath,
		ms: Date.now() - started,
	};
}

const seconds = (ms) => `${(ms / 1000).toFixed(1)}s`;

function tail(file, n = 30) {
	try {
		return readFileSync(file, "utf8")
			.trimEnd()
			.split("\n")
			.slice(-n)
			.join("\n");
	} catch {
		return "";
	}
}

/**
 * Runs the selected jobs: jobs without Docker `parallel` at a time, then (with `parallel` above 1) the
 * `exclusive` ones, then Docker jobs, one by one. Stops at the
 * first failure unless `keepGoing`. Resolves to the results in run order.
 */
export async function runJobs(jobs, ctx) {
	const results = [];
	let failed = false;
	const cancelled = () => (failed && !ctx.keepGoing) || !!ctx.interrupted?.();
	const report = (r) => {
		results.push(r);
		if (r.status === "fail") failed = true;
		const line = `${r.status.toUpperCase().padEnd(9)} ${r.id} (${seconds(r.ms)})`;
		ctx.print(
			r.status === "fail"
				? `${line}  step "${r.failedStep}", log: ${r.log}`
				: line,
		);
		if (r.status === "fail" && !ctx.verbose) ctx.print(indent(tail(r.log)));
	};
	const runCtx = { ...ctx, cancelled };
	const width = Math.max(1, ctx.parallel ?? 1);
	// With --jobs, an `exclusive` job (it writes build outputs another job writes too) runs after
	// the parallel ones, one at a time, before the Docker jobs.
	const alone = (j) => usesDocker(j) || (width > 1 && !!j.exclusive);
	const quick = jobs.filter((j) => !alone(j));
	const rest = [
		...jobs.filter((j) => alone(j) && !usesDocker(j)),
		...jobs.filter((j) => usesDocker(j)),
	];
	let next = 0;
	const worker = async () => {
		while (next < quick.length && !cancelled()) {
			const job = quick[next++];
			ctx.print(`run       ${job.id}`);
			report(await runJob(job, runCtx));
		}
	};
	await Promise.all(
		Array.from({ length: Math.min(width, quick.length) }, worker),
	);
	for (const job of rest) {
		if (cancelled()) break;
		ctx.print(`run       ${job.id}`);
		report(await runJob(job, runCtx));
	}
	const ran = new Set(results.map((r) => r.id));
	for (const job of jobs)
		if (!ran.has(job.id))
			results.push({ id: job.id, status: "skipped", ms: 0, log: null });
	return results;
}

const indent = (s) =>
	s
		.split("\n")
		.map((l) => `    | ${l}`)
		.join("\n");

// --- CLI -----------------------------------------------------------------------------------------

export function parseArgs(argv) {
	const opts = {
		command: "run",
		base: null,
		rev: "HEAD",
		parallel: 1,
		keepGoing: false,
		verbose: false,
		json: false,
		full: false,
	};
	const args = [...argv];
	if (args[0] === "verify") {
		opts.command = "verify";
		args.shift();
	}
	const value = (flag) => {
		const v = args.shift();
		if (v === undefined || v.startsWith("--"))
			throw new Error(`${flag} needs a value`);
		return v;
	};
	while (args.length > 0) {
		const a = args.shift();
		if (a === "--tier" || a.startsWith("--tier="))
			throw new Error(
				"--tier is gone: local CI is one run of the jobs your changes touch (openspec slim-local-ci). Run it without --tier",
			);
		else if (a === "--base") opts.base = value(a);
		else if (a === "--rev") opts.rev = value(a);
		else if (a === "--jobs" || a === "-j") opts.parallel = Number(value(a));
		else if (a === "--keep-going") opts.keepGoing = true;
		else if (a === "--full") opts.full = true;
		else if (a === "--verbose" || a === "-v") opts.verbose = true;
		else if (a === "--json") opts.json = true;
		else if (a === "--list") opts.command = "list";
		else if (a === "--preflight") opts.command = "preflight";
		else if (a === "--help" || a === "-h") opts.command = "help";
		else throw new Error(`unknown argument ${a}`);
	}
	if (!Number.isInteger(opts.parallel) || opts.parallel < 1)
		throw new Error("--jobs must be a positive integer");
	if (opts.command !== "verify" && opts.json)
		throw new Error("--json is for verify");
	if (opts.command !== "verify" && opts.rev !== "HEAD")
		throw new Error("--rev is for verify");
	if (opts.command === "verify" && opts.full)
		throw new Error("--full is for a run, --list or --preflight");
	return opts;
}

function formatList(selection, jobs, print, deferred = []) {
	const selected = new Map(selection.map((s) => [s.job.id, s]));
	print("Selected:");
	if (selection.length === 0) print("  (none)");
	for (const { job, reason, matched } of selection) {
		const why =
			reason === "always"
				? "always"
				: `${matched[0]}${matched.length > 1 ? ` (+${matched.length - 1} more)` : ""}${reason === "changed" ? "" : `, ${reason}`}`;
		print(`  ${job.id.padEnd(26)}  ${why}`);
	}
	const idle = jobs.filter(
		(j) => isRunnable(j) && !selected.has(j.id) && !deferred.includes(j.id),
	);
	if (deferred.length > 0)
		print(
			`Not selected (unchanged since the last green run; --full runs them): ${deferred.join(", ")}`,
		);
	if (idle.length > 0)
		print(
			`Not selected (no changed file under their paths): ${idle.map((j) => j.id).join(", ")}`,
		);
	const gh = jobs.filter((j) => !isRunnable(j));
	if (gh.length > 0) {
		print("GitHub only:");
		for (const j of gh) print(`  ${j.id.padEnd(26)}  ${j.githubOnly}`);
	}
}

const HELP = `Usage:
  ${SCRIPT} [--base <branch>] [--full] [--jobs N] [--keep-going] [--verbose]
  ${SCRIPT} --list | --preflight [--base <branch>] [--full]
  ${SCRIPT} verify [--rev <rev>] [--json]`;

/**
 * The CLI. `deps` replaces the manifest, the shell environment, the probes, the PR lookup and the
 * output in tests. Resolves to the exit code.
 */
export async function main(argv, deps = {}) {
	const print = deps.print ?? ((s) => console.log(s));
	const printErr = deps.printErr ?? ((s) => console.error(s));
	const cwd = deps.cwd ?? process.cwd();
	const shellEnv = deps.env ?? process.env;
	let opts;
	try {
		opts = parseArgs(argv);
	} catch (err) {
		printErr(`${err.message}\n${HELP}`);
		return 2;
	}
	if (opts.command === "help") {
		print(HELP);
		return 0;
	}

	if (opts.command === "verify") {
		const r = verify(cwd, opts);
		if (opts.json)
			print(
				JSON.stringify(
					r.ok
						? r.stamp
						: {
								missing: {
									rev: r.rev,
									tree: r.tree ?? null,
									error: r.error,
								},
							},
				),
			);
		else if (r.error) printErr(`local CI: ${r.error}`);
		else if (r.ok)
			print(
				`local CI: ${r.rev} (tree ${r.tree.slice(0, 12)}) passed at ${r.stamp.at}.`,
			);
		else
			printErr(
				`local CI: no passing run for ${r.rev} (tree ${r.tree.slice(0, 12)})` +
					`${r.stamp && r.stamp.version !== STAMP_VERSION ? "; its stamp is from the earlier tiered runner" : ""}. Run: ${SCRIPT}`,
			);
		return r.ok ? 0 : r.error ? 2 : 1;
	}

	const jobs = deps.jobs ?? (await import("./ci-local.jobs.mjs")).JOBS;
	let root;
	let common;
	let change;
	let tree;
	let head;
	try {
		root = repoRoot(cwd);
		common = commonDir(cwd);
		change = changedFiles(root, opts.base, deps.prBase);
		tree = treeOf(root);
		head = git(root, ["rev-parse", "HEAD"]);
	} catch (err) {
		printErr(`local CI: ${err.message}`);
		return 2;
	}
	// The image builds and E2E go by the changes since the last green run, unless --full. Only the
	// branch's own: a merge of the base brings files that the base's CI already tested.
	const green = opts.full ? null : lastGreen(root, common, change.mergeBase);
	const own = new Set(change.files);
	const sinceGreen = green
		? (
				tryGit(root, [
					"diff",
					"--no-renames",
					"--name-only",
					green.sha,
					"HEAD",
				]) ?? ""
			)
				.split("\n")
				.filter((f) => f && own.has(f))
		: change.files;
	const selection = selectJobs(jobs, {
		files: change.files,
		sinceGreen,
		full: opts.full,
	});
	const chosen = new Set(selection.map((s) => s.job.id));
	const deferred = selectJobs(
		jobs.filter((j) => j.full),
		{ files: change.files, full: true },
	)
		.map((s) => s.job.id)
		.filter((id) => !chosen.has(id));
	print(
		`local CI: ${change.files.length} files changed since ${change.ref} (${change.mergeBase.slice(0, 12)}), ${selection.length} jobs selected.`,
	);
	print(
		opts.full
			? "local CI: --full: image builds and E2E go by the branch's changes."
			: green
				? `local CI: image builds and E2E go by the ${sinceGreen.length} files changed since the last green run (${green.sha.slice(0, 12)})${deferred.length ? `; not run: ${deferred.join(", ")} (--full runs them)` : ""}.`
				: "local CI: no green run on this branch yet, so image builds and E2E go by the branch's changes.",
	);

	if (opts.command === "list") {
		formatList(selection, jobs, print, deferred);
		return 0;
	}

	const selected = selection.map((s) => s.job);
	const probes = deps.probes ?? systemProbes(root, shellEnv);
	const pre = evaluatePreflight(collectNeeds(selected), probes);
	print(`\nPreflight:\n${formatPreflight(pre)}`);
	if (!pre.ok) {
		printErr(
			`\nlocal CI: the preflight found ${pre.rows.filter((r) => r.level === "fail").length} problem(s). Nothing ran, no stamp written.`,
		);
		return 3;
	}
	if (opts.command === "preflight") return 0;

	const dirty = dirtyTracked(root);
	if (dirty.length > 0)
		printErr(
			`\nlocal CI: tracked files have uncommitted changes, so this run will NOT be stamped (commit or stash them):\n${dirty
				.slice(0, 10)
				.map((l) => `  ${l}`)
				.join("\n")}`,
		);
	const paths = selected.some((j) => j.always)
		? null
		: selected.flatMap((j) => j.paths ?? []);
	const untracked = untrackedFiles(root).filter(
		(f) => paths === null || paths.some((p) => matchesPath(f, p)),
	);
	if (untracked.length > 0)
		printErr(
			`\nlocal CI: untracked files under the selected jobs' paths can change the result but are not in the stamped tree:\n${untracked
				.slice(0, 10)
				.map((f) => `  ${f}`)
				.join(
					"\n",
				)}${untracked.length > 10 ? `\n  (+${untracked.length - 10} more)` : ""}`,
		);

	const started = Date.now();
	print("");
	// The first Ctrl-C ends the running steps and lets the current job's `after` steps (compose
	// down, the relay) run; the steps run in their own process groups, so the terminal's signal
	// does not reach them. A second signal exits at once.
	let interrupted = false;
	const onSignal = () => {
		if (interrupted) {
			for (const child of live) killGroup(child);
			process.exit(130);
		}
		interrupted = true;
		printErr(
			"\nlocal CI: interrupted. Running the current job's cleanup steps; signal again to exit at once.",
		);
		for (const child of live) killGroup(child);
	};
	process.on("SIGINT", onSignal);
	process.on("SIGTERM", onSignal);
	const results = await runJobs(selected, {
		root,
		logs: logDir(common, tree),
		shellEnv,
		dockerHost: pre.dockerHost,
		runnerEnv: {
			BASE_REF: change.base,
			BASE_SHA: change.mergeBase,
			HEAD_SHA: head,
			NATIVE_ARCH: nativeArch(),
		},
		parallel: opts.parallel,
		keepGoing: opts.keepGoing,
		verbose: opts.verbose,
		print,
		interrupted: () => interrupted,
	});
	process.removeListener("SIGINT", onSignal);
	process.removeListener("SIGTERM", onSignal);
	if (interrupted) {
		printErr("\nlocal CI: interrupted. No stamp written.");
		return 130;
	}

	const failures = results.filter((r) => r.status === "fail");
	print(`\n${results.length} jobs in ${seconds(Date.now() - started)}:`);
	for (const r of results)
		print(
			`  ${r.status.padEnd(9)} ${r.id.padEnd(26)} ${r.ms ? seconds(r.ms) : ""}${r.status === "fail" ? `  ${r.log}` : ""}`,
		);
	if (failures.length > 0) {
		printErr(
			`\nlocal CI: ${failures.map((r) => r.id).join(", ")} failed. No stamp written.`,
		);
		return 1;
	}
	if (results.some((r) => r.status !== "pass")) {
		printErr("\nlocal CI: not every job ran. No stamp written.");
		return 1;
	}
	// A run that started dirty tested the uncommitted changes, not the tree, even when they are gone
	// (stashed or reverted) by the end.
	if (
		dirty.length > 0 ||
		dirtyTracked(root).length > 0 ||
		treeOf(root) !== tree
	) {
		printErr(
			"\nlocal CI: every job passed, but the tracked tree was dirty or HEAD moved during the run, so no stamp was written. Commit, then run again.",
		);
		return 4;
	}
	writeStamp(common, {
		tree,
		head,
		base: change.ref,
		jobs: results.map((r) => ({ id: r.id, status: r.status })),
		full: opts.full,
		...(green ? { since: green.sha } : {}),
		at: new Date().toISOString(),
		version: STAMP_VERSION,
	});
	print(
		`\nlocal CI: passed. Stamped tree ${tree.slice(0, 12)}: ${stampPath(common, tree)}`,
	);
	return 0;
}

if (
	process.argv[1] &&
	resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
	main(process.argv.slice(2)).then(
		(code) => process.exit(code),
		(err) => {
			console.error(err?.stack ?? String(err));
			process.exit(2);
		},
	);
}
