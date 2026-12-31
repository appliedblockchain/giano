#!/usr/bin/env node
// The wallet storybook follows the wallet UI (openspec: wallet-storybook, design D8): a pull request
// that changes the stock wallet's screens also changes a flow script under e2e/storybook/flows/, or
// one of its commits says why it need not, with the trailer `Storybook-Unchanged: <reason>`.
//
// Compares changed files with the pull request's own base, BASE_REF. It starts no wallet and takes no
// screenshot. With no BASE_REF (ci.yml called as the release gate) there is nothing to compare, and it
// passes: ci-passed counts a skipped job as a failure.
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const FLOWS = "e2e/storybook/flows/";
const TRAILER = "Storybook-Unchanged";

/** Whether a changed file can change what a wallet screen shows. */
export const isWalletUi = (path) =>
	(path.startsWith("services/wallet-web/src/") ||
		path === "services/wallet-web/index.html") &&
	!/\.(test|spec)\.[cm]?[jt]sx?$/.test(path);

/**
 * @param {{ files: string[], reasons: string[] }} change the files the pull request changes, and the
 *   value of each exemption trailer in its commits ("" for an empty one)
 * @returns {{ ok: boolean, message: string }}
 */
export function checkStorybook({ files, reasons }) {
	const views = files.filter(isWalletUi);
	if (views.length === 0)
		return { ok: true, message: "No change to the wallet UI." };
	if (files.some((path) => path.startsWith(FLOWS)))
		return {
			ok: true,
			message: "The wallet UI changed, and so did the storybook.",
		};
	const given = reasons.filter((reason) => reason !== "");
	if (given.length > 0)
		return {
			ok: true,
			message: `The wallet UI changed, and the storybook need not: ${given.join("; ")}`,
		};
	return {
		ok: false,
		message: [
			"This pull request changes the wallet UI and not the wallet storybook:",
			...views.map((path) => `  ${path}`),
			"",
			...(reasons.length > 0
				? [`A commit has a ${TRAILER} trailer with no reason.`, ""]
				: []),
			"Either:",
			`- a screen was added or removed, or a step to one changed: update its flow script in ${FLOWS}.`,
			'  The table in e2e/README.md, "The wallet storybook", says which script shows which view.',
			"- the screens and the steps are the same, for example after a change of wording or style: say so",
			"  in the last paragraph of a commit message of this pull request:",
			`    ${TRAILER}: <reason>`,
		].join("\n"),
	};
}

/** What the commits of HEAD that are not in `base` change. */
export function readChange(base, cwd = process.cwd()) {
	const git = (...args) => execFileSync("git", args, { cwd, encoding: "utf8" });
	return {
		// Without renames, a moved view is reported at its old and its new path.
		files: git("diff", "--name-only", "--no-renames", "-z", `${base}...HEAD`)
			.split("\0")
			.filter(Boolean),
		reasons: git(
			"log",
			`--format=%(trailers:key=${TRAILER},unfold)`,
			`${base}..HEAD`,
		)
			.split("\n")
			.filter(Boolean)
			.map((line) => line.slice(line.indexOf(":") + 1).trim()),
	};
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
	const base = process.env.BASE_REF;
	if (!base) {
		console.log("Not a pull request: nothing to compare.");
	} else {
		const { ok, message } = checkStorybook(readChange(`origin/${base}`));
		(ok ? console.log : console.error)(message);
		if (!ok) process.exitCode = 1;
	}
}
