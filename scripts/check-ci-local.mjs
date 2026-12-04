#!/usr/bin/env node
// Local CI manifest drift check (openspec: local-ci, pr-pipeline-guardrails design D1).
//
//   node scripts/check-ci-local.mjs   check scripts/ci-local.jobs.mjs against .github/workflows
//
// Every job of every workflow that runs on pull_request must be referenced by an entry of the local
// CI manifest, either one that runs it locally or one marked `githubOnly` with a reason. Fails when a
// job is neither, when an entry names a workflow or job that does not exist, and when an entry is
// malformed (no `ci`, a leftover tier, no steps, a duplicate id).

import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseDocument } from "yaml";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
export const WORKFLOWS_DIR = ".github/workflows";
export const MANIFEST = "scripts/ci-local.jobs.mjs";

const isObject = (v) =>
	v !== null && typeof v === "object" && !Array.isArray(v);
const PR_EVENTS = ["pull_request", "pull_request_target"];

/** True when a workflow's `on` includes a pull_request event, in any of its three forms. */
export function runsOnPullRequest(on) {
	if (typeof on === "string") return PR_EVENTS.includes(on);
	if (Array.isArray(on)) return on.some((e) => PR_EVENTS.includes(e));
	if (isObject(on)) return Object.keys(on).some((e) => PR_EVENTS.includes(e));
	return false;
}

/**
 * The workflows as `{ file, pullRequest, jobs }`, from `{ [file]: yamlText }`, plus parse errors.
 * GitHub reads `on` as a key; YAML 1.1 parsers read it as `true`, so both are looked at.
 */
export function readWorkflows(texts) {
	const workflows = [];
	const errors = [];
	for (const [file, text] of Object.entries(texts)) {
		const doc = parseDocument(text, { merge: true });
		if (doc.errors.length > 0) {
			errors.push(
				...doc.errors.map((e) => `${file} is not valid YAML: ${e.message}`),
			);
			continue;
		}
		const w = doc.toJS({ maxAliasCount: 1000 });
		if (!isObject(w) || !isObject(w.jobs)) {
			errors.push(`${file} has no jobs map`);
			continue;
		}
		workflows.push({
			file,
			pullRequest: runsOnPullRequest(w.on ?? w.true),
			jobs: Object.keys(w.jobs),
		});
	}
	return { workflows, errors };
}

/** Errors for manifest entries that are malformed on their own. */
export function checkManifestShape(jobs) {
	const errors = [];
	const seen = new Set();
	if (!Array.isArray(jobs)) return [`${MANIFEST} must export JOBS as an array`];
	for (const [i, job] of jobs.entries()) {
		const at = `${MANIFEST}: entry ${job?.id ?? `#${i}`}`;
		if (!isObject(job) || typeof job.id !== "string" || !job.id) {
			errors.push(`${MANIFEST}: entry #${i} has no id`);
			continue;
		}
		if (seen.has(job.id)) errors.push(`${at} is a duplicate id`);
		seen.add(job.id);
		if (
			!Array.isArray(job.ci) ||
			job.ci.length === 0 ||
			job.ci.some((r) => typeof r !== "string" || !/^[^#\s]+#[^#\s]+$/.test(r))
		)
			errors.push(`${at} needs \`ci\`: a list of "<workflow file>#<job id>"`);
		if (job.githubOnly !== undefined) {
			if (typeof job.githubOnly !== "string" || !job.githubOnly.trim())
				errors.push(`${at}: githubOnly must give the reason`);
			if (job.run) errors.push(`${at} is githubOnly, so it has no run steps`);
			continue;
		}
		if (job.tier !== undefined)
			errors.push(
				`${at}: tier is gone, local CI is one run (openspec slim-local-ci)`,
			);
		if (!job.always && (!Array.isArray(job.paths) || job.paths.length === 0))
			errors.push(
				`${at} is neither \`always\` nor has \`paths\`, so it never runs`,
			);
		const steps = [...(job.run ?? []), ...(job.after ?? [])];
		if (!Array.isArray(job.run) || job.run.length === 0)
			errors.push(
				`${at} has no run steps; mark it githubOnly with a reason instead`,
			);
		for (const s of steps)
			if (
				!isObject(s) ||
				typeof s.name !== "string" ||
				!Array.isArray(s.cmd) ||
				s.cmd.length === 0 ||
				s.cmd.some((a) => typeof a !== "string")
			)
				errors.push(`${at} has a step without a name and a command array`);
	}
	return errors;
}

/**
 * Errors for pull_request jobs no manifest entry references, and for manifest references to a
 * workflow or job that does not exist.
 */
export function checkDrift(jobs, workflows) {
	const errors = [];
	const refs = new Map();
	for (const job of jobs)
		for (const ref of job.ci ?? [])
			refs.set(ref, [...(refs.get(ref) ?? []), job.id]);
	const known = new Set(
		workflows.flatMap((w) => w.jobs.map((j) => `${w.file}#${j}`)),
	);
	for (const w of workflows.filter((w) => w.pullRequest))
		for (const j of w.jobs)
			if (!refs.has(`${w.file}#${j}`))
				errors.push(
					`${WORKFLOWS_DIR}/${w.file}: job ${j} runs on pull_request, but no entry in ${MANIFEST} references "${w.file}#${j}". Add a local entry with its commands, or one with githubOnly and the reason.`,
				);
	for (const [ref, ids] of refs)
		if (!known.has(ref))
			errors.push(
				`${MANIFEST}: ${ids.join(", ")} references "${ref}", which is not a job of any workflow in ${WORKFLOWS_DIR}.`,
			);
	return errors;
}

/** Runs every check on the repository at `root`. */
export async function checkRepository(root = ROOT, jobs) {
	const manifest = jobs ?? (await import(join(root, MANIFEST))).JOBS;
	const texts = Object.fromEntries(
		readdirSync(join(root, WORKFLOWS_DIR))
			.filter((f) => /\.ya?ml$/.test(f))
			.map((f) => [f, readFileSync(join(root, WORKFLOWS_DIR, f), "utf8")]),
	);
	const { workflows, errors } = readWorkflows(texts);
	return {
		errors: [
			...errors,
			...checkManifestShape(manifest),
			...checkDrift(manifest, workflows),
		],
		workflows,
		jobs: manifest,
	};
}

if (
	process.argv[1] &&
	resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
	const { errors, workflows, jobs } = await checkRepository();
	for (const e of errors) console.error(e);
	if (errors.length > 0) process.exit(1);
	const pr = workflows.filter((w) => w.pullRequest);
	const local = jobs.filter((j) => !j.githubOnly).length;
	console.log(
		`${MANIFEST}: every job of the ${pr.length} pull_request workflows (${pr.map((w) => w.file).join(", ")}) is mapped: ${local} local entries, ${jobs.length - local} GitHub-only.`,
	);
}
