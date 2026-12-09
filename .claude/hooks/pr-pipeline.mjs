#!/usr/bin/env node
// PR pipeline hooks (openspec: pr-automation, design D1, D3, D7, D9, D11).
//
// Claude Code runs this script from .claude/settings.json, through pr-pipeline-entry.sh and
// pr-pipeline-entry.mjs, which skip commands that cannot concern the pipeline:
//   post-bash  PostToolUse, sync         `gh pr create` without --draft: tell the model to open a draft;
//                                        a push: post the local-ci commit status from the stamp
//   wait       PostToolUse, asyncRewake  `git push` / `arm ci`: wait for CI on the pushed commit
//                                        `gh pr edit --add-reviewer @copilot` / `arm copilot`: wait for Copilot
//                                        exit 0 = nothing to do (silent), exit 2 = wake the session (stderr)
//   post-bash-failure  PostToolUseFailure, sync  a failed Bash call whose push landed, or that
//                                        requested Copilot: ask the model to run the `arm` line
//   pre-bash   PreToolUse, sync          `gh pr ready`: deny until the reviews cover the head (ledger);
//                                        this gate fails closed. Pushes are never gated.
// Agents and the pipeline skill call it directly:
//   arm <ci|copilot> <PR> [--sha <SHA>]  a no-op the `wait` hook recognises; how a subagent's push or
//                                        Copilot request gets a wait in the main session (D1).
//                                        --sha: the full SHA pushed (else GitHub's head at arm time)
//   lock <PR> <stage> | unlock <PR> <stage>
//   declined <PR>                        the developer said the PR is not done: stop suggesting finalize
//   finalizing <PR> on|off               while on, green CI also wakes the session (to mark ready)
//   publish-local-ci [rev]               post local-ci for a pushed commit whose tree has a stamp
//
// Hook input from a subagent (it carries agent_id) is ignored: its output would go to the subagent.
// GIANO_PR_PIPELINE=off or the PR label ai-pipeline:off turns everything off. No dependencies.

import { execFileSync, spawnSync } from "node:child_process";
import {
	existsSync,
	linkSync,
	mkdirSync,
	readFileSync,
	renameSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { basename, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ciState, readLedger } from "../../scripts/pr-ledger.mjs";

export { ciState };

export const OPT_OUT_LABEL = "ai-pipeline:off";
export const COPILOT_BOT = "copilot-pull-request-reviewer[bot]";
export const POLL_MS = 30_000;
export const CI_DEADLINE_MS = 110 * 60_000;
export const COPILOT_DEADLINE_MS = 60 * 60_000;
export const NO_CHECKS_GRACE_MS = 10 * 60_000;
export const LOCK_TTL_MS = 90 * 60_000;
export const MAX_GH_ERRORS = 10;

// ---------------------------------------------------------------------------------------------
// Shell command parsing

/**
 * Split a shell command into words and control operators, honouring quotes and escapes.
 * Redirections (`2>&1`, `> log`, `&>> log`, `< in`) are dropped together with their target, so they
 * never look like arguments, and the bodies of here-documents (`<<EOF` … `EOF`) are skipped.
 * A command substitution the line does not split on, `` `…` `` (outside single quotes) or `"$(…)"`,
 * also gives a `{ sub }` token with its text, before the word that holds it; the word itself is
 * unchanged. The text is best effort (a backtick inside one ends it), so it is classified for
 * `gh pr ready` and nothing else. Each here-document body gives a `{ heredoc }` token with its
 * text, after the newline that ends its command line; it is data, unless a shell reads it.
 */
export function tokenize(command) {
	const tokens = [];
	let word = null;
	let quote = null;
	let subEnd = -1; // the end of the last substitution recorded: none starts inside it
	const substitution = (i) => {
		let end;
		if (command[i] === "`") {
			end = command.indexOf("`", i + 1);
			if (end < 0) end = command.length;
			tokens.push({ sub: command.slice(i + 1, end) });
		} else {
			// The `)` that closes it is the first one the shell would read as an operator at depth
			// 0: tokenizing the rest skips quotes and here-document bodies.
			const rest = command.slice(i + 2);
			let depth = 0;
			end = command.length;
			for (const t of tokenize(rest))
				if (t.op === "(") depth++;
				else if (t.op === ")" && --depth < 0) {
					end = i + 2 + t.at;
					break;
				}
			tokens.push({ sub: command.slice(i + 2, end) });
		}
		subEnd = end;
	};
	let dropNext = false; // the next word is the target of a redirection
	let heredocNext = null; // ...and that redirection is a here-document: `{ strip }`
	let heredocs = []; // here-documents whose bodies start after the next newline
	const push = () => {
		if (word !== null) {
			if (dropNext) {
				if (heredocNext) heredocs.push({ delim: word, ...heredocNext });
				dropNext = false;
				heredocNext = null;
			} else tokens.push({ word });
		}
		word = null;
	};
	// Skip the bodies of pending here-documents, from index k; return the index after them.
	const skipHeredocs = (k) => {
		for (const h of heredocs) {
			const body = [];
			while (k < command.length) {
				let end = command.indexOf("\n", k);
				if (end < 0) end = command.length;
				const line = command.slice(k, end);
				k = end + 1;
				if ((h.strip ? line.replace(/^\t+/, "") : line) === h.delim) break;
				body.push(line);
			}
			tokens.push({ heredoc: body.join("\n") });
		}
		heredocs = [];
		return k;
	};
	// At a `<` or `>` (or the `&` of `&>`), consume the redirection operator; return the new index.
	const redirection = (i) => {
		if (word !== null && /^\d+$/.test(word)) word = null; // the fd of `2>`
		push();
		let j = i;
		if (command[j] === "&") j++;
		const dir = command[j];
		j++;
		if (dir === ">" && ">|".includes(command[j] ?? " ")) j++;
		else if (dir === "<" && command[j] === "<") {
			j++;
			if (command[j] === "<") j++;
			else {
				heredocNext = { strip: command[j] === "-" };
				if (heredocNext.strip) j++;
			}
		} else if (dir === "<" && command[j] === ">") j++;
		if (command[j] === "&") {
			const dup = command.slice(j + 1).match(/^(\d+|-)(?=$|[\s;&|()<>])/);
			if (dup) return j + dup[0].length; // `>&1`, `<&-`: no target word
			j++;
		}
		dropNext = true;
		return j - 1;
	};
	for (let i = 0; i < command.length; i++) {
		const ch = command[i];
		if (
			quote !== "'" &&
			i > subEnd &&
			(ch === "`" || (quote === '"' && ch === "$" && command[i + 1] === "("))
		)
			substitution(i);
		if (quote) {
			if (ch === quote) quote = null;
			else if (ch === "\\" && quote === '"' && command[i + 1] === "\n") i++;
			else if (ch === "\\" && quote === '"' && i + 1 < command.length)
				word += command[++i];
			else word += ch;
			continue;
		}
		if (ch === "'" || ch === '"') {
			quote = ch;
			word ??= "";
		} else if (ch === "\\" && command[i + 1] === "\n") {
			i++; // a line continuation joins the lines
		} else if (ch === "\\" && i + 1 < command.length) {
			word = (word ?? "") + command[++i];
		} else if (/\s/.test(ch) && ch !== "\n") {
			push();
		} else if (ch === "#" && word === null) {
			while (i + 1 < command.length && command[i + 1] !== "\n") i++;
		} else if (
			ch === "<" ||
			ch === ">" ||
			(ch === "&" && command[i + 1] === ">")
		) {
			i = redirection(i);
		} else if ("\n;&|()".includes(ch)) {
			push();
			dropNext = false;
			heredocNext = null;
			const two = command.slice(i, i + 2);
			if (two === "&&" || two === "||") i++;
			tokens.push({
				op: ch === "\n" ? ";" : two === "&&" || two === "||" ? two : ch,
				at: i,
			});
			// A here-document's body is data, not commands.
			if (ch === "\n" && heredocs.length) i = skipHeredocs(i + 1) - 1;
		} else {
			word = (word ?? "") + ch;
		}
	}
	push();
	return tokens;
}

/**
 * The simple commands of a shell line, each `{ argv, subs }`: its argv array with leading
 * VAR=value removed, and the text of the command substitutions in its words (see tokenize).
 */
export function commands(command) {
	const out = [];
	let current = { argv: [], subs: [] };
	const flush = () => {
		if (current.argv.length || current.subs.length) out.push(current);
		current = { argv: [], subs: [] };
	};
	for (const t of tokenize(command)) {
		if (t.heredoc !== undefined) continue;
		if (t.op) flush();
		else if (t.sub !== undefined) current.subs.push(t.sub);
		else current.argv.push(t.word);
	}
	flush();
	return out.map(({ argv, subs }) => {
		let i = 0;
		while (i < argv.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(argv[i])) i++;
		return { argv: argv.slice(i), subs, words: argv.length };
	});
}

/** The simple commands of a shell line, each as an argv array, with leading VAR=value removed. */
export function simpleCommands(command) {
	return commands(command)
		.filter((c) => c.words)
		.map((c) => c.argv);
}

const GIT_GLOBAL_WITH_VALUE = new Set([
	"-C",
	"-c",
	"--git-dir",
	"--work-tree",
	"--namespace",
]);

/** For `git [globals] <sub> ...`: `{ sub, cwd, args }`, or null. */
function gitCommand(argv) {
	if (argv[0] !== "git") return null;
	let i = 1;
	let cwd = null;
	while (i < argv.length && argv[i].startsWith("-")) {
		if (argv[i] === "-C") cwd = argv[i + 1];
		i += GIT_GLOBAL_WITH_VALUE.has(argv[i]) ? 2 : 1;
	}
	return i < argv.length
		? { sub: argv[i], cwd, args: argv.slice(i + 1) }
		: null;
}

/** For `git [globals] push ...`: `{ cwd, args }`, or null. */
function gitPush(argv) {
	const g = gitCommand(argv);
	return g?.sub === "push" ? { cwd: g.cwd, args: g.args } : null;
}

/** The PR selector of a `gh pr <sub>` command: a number (also from a PR URL), a branch, or null. */
function prArg(args) {
	for (let i = 0; i < args.length; i++) {
		const a = args[i];
		if (a.startsWith("-")) {
			if (
				!a.includes("=") &&
				i + 1 < args.length &&
				!args[i + 1].startsWith("-") &&
				VALUE_FLAGS.has(a)
			)
				i++;
			continue;
		}
		const m = a.match(
			/^(?:https:\/\/github\.com\/[^/]+\/[^/]+\/pull\/)?(\d+)$/,
		);
		return m ? Number(m[1]) : a; // otherwise a branch name (or URL) that `gh pr view` resolves
	}
	return null;
}
/** The `gh pr` flags (edit, ready, create, view and the global ones) that take a value. */
const VALUE_FLAGS = new Set([
	"--add-reviewer",
	"--remove-reviewer",
	"--add-label",
	"--remove-label",
	"--remove-assignee",
	"--add-project",
	"--remove-project",
	"--project",
	"-p",
	"-m",
	"--template",
	"-T",
	"--json",
	"--jq",
	"-q",
	"--title",
	"-t",
	"--body",
	"-b",
	"--base",
	"-B",
	"--repo",
	"-R",
	"--add-assignee",
	"--milestone",
	"--body-file",
	"-F",
	"--head",
	"-H",
	"--label",
	"-l",
	"--reviewer",
	"-r",
	"--assignee",
	"-a",
]);

/**
 * `{ repo }` when a `gh pr` command names its repository (`-R`/`--repo`, or a PR URL), lower-cased
 * as `owner/name`; `{}` otherwise.
 */
function repoOf(args) {
	const named =
		flagValues(args, "--repo")[0] ??
		flagValues(args, "-R")[0] ??
		args
			.map(
				(a) =>
					a.match(/^https:\/\/github\.com\/([^/]+\/[^/]+)\/pull\/\d+/)?.[1],
			)
			.find(Boolean);
	return named ? { repo: normalizeRepo(named) } : {};
}
export const normalizeRepo = (repo) =>
	repo
		.trim()
		.toLowerCase()
		.replace(/^https?:\/\//, "")
		.replace(/^github\.com\//, "")
		.replace(/\.git$/, "")
		.replace(/\/$/, "");

/** The values of a flag that may repeat or use `=`, split on commas. */
function flagValues(args, flag) {
	const values = [];
	for (let i = 0; i < args.length; i++) {
		if (args[i] === flag && i + 1 < args.length) values.push(args[++i]);
		else if (args[i].startsWith(`${flag}=`))
			values.push(args[i].slice(flag.length + 1));
	}
	return values.flatMap((v) => v.split(",")).map((v) => v.trim());
}

/** `dir` joined to the directory `base` (null: the session's cwd), with `~` expanded. */
function chdir(base, dir) {
	const expanded = dir.replace(/^~(?=$|\/)/, homedir());
	return isAbsolute(expanded) ? expanded : join(base ?? ".", expanded);
}

/**
 * Commands that run the command after them: the options that take a value as the next word, whether
 * `NAME=value` words may come before the command (env), and how many positional words precede it
 * (timeout's duration).
 */
const WRAPPERS = {
	command: {},
	builtin: {},
	exec: { values: ["-a"] },
	nohup: {},
	time: { values: ["-f", "-o", "--format", "--output"] },
	sudo: {
		values: [
			"-u",
			"-g",
			"-C",
			"-D",
			"-h",
			"-p",
			"-r",
			"-t",
			"-T",
			"-U",
			"--user",
			"--group",
			"--close-from",
			"--chdir",
			"--host",
			"--prompt",
			"--role",
			"--type",
			"--command-timeout",
			"--other-user",
		],
	},
	env: {
		values: ["-u", "-C", "-S", "--unset", "--chdir", "--split-string"],
		assignments: true,
	},
	timeout: {
		values: ["-s", "-k", "--signal", "--kill-after"],
		positionals: 1,
	},
	nice: { values: ["-n", "--adjustment"] },
	ionice: {
		values: [
			"-c",
			"-n",
			"-p",
			"-P",
			"-u",
			"--class",
			"--classdata",
			"--pid",
			"--pgid",
			"--uid",
		],
	},
	stdbuf: { values: ["-i", "-o", "-e", "--input", "--output", "--error"] },
	caffeinate: { values: ["-t", "-w"] },
	xargs: {
		values: [
			"-a",
			"-d",
			"-E",
			"-I",
			"-L",
			"-n",
			"-P",
			"-s",
			"--arg-file",
			"--delimiter",
			"--max-args",
			"--max-chars",
			"--max-procs",
			"--process-slot-var",
		],
	},
};
const SHELLS = new Set(["bash", "sh", "zsh", "dash"]);

/**
 * `gh` with its global flags moved after the subcommand: `gh -R o/r pr ready 7` and
 * `gh pr -R o/r ready 7` read as `gh pr ready 7 -R o/r`, so the repository still reaches repoOf.
 */
function ghArgv(argv) {
	const words = argv.slice(1);
	const flags = [];
	const rest = [];
	for (let i = 0; i < words.length; i++) {
		const w = words[i];
		if (rest.length < 2 && (w === "-R" || w === "--repo")) {
			flags.push(w, words[i + 1] ?? "");
			i++;
		} else if (rest.length < 2 && (/^--repo=/.test(w) || /^-R./.test(w)))
			flags.push(
				w.startsWith("-R") ? "-R" : "--repo",
				w.replace(/^(-R|--repo=)/, ""),
			);
		else rest.push(w);
	}
	return ["gh", ...rest, ...flags];
}

/** Text that looks like it marks a PR ready: `gh … ready` or the GraphQL mutation. */
const READY_TEXT = /\bgh\b[^\n;&|]*\bready\b|markPullRequestReadyForReview/;
const mentionsReady = (text) =>
	READY_TEXT.test(
		String(text)
			.replace(/\\\n/g, "")
			.replace(/["'\\]/g, ""),
	);
/** Shell words that may stand before a command: `if gh pr ready 7; then …`, `while …; do git push`. */
const KEYWORDS = new Set([
	"if",
	"then",
	"elif",
	"else",
	"do",
	"while",
	"until",
	"!",
	"{",
]);

/**
 * The command a simple command runs, without wrappers (`env -u X A=1`, `timeout 60`, `nice -n 5`,
 * `command`, `time`, `nohup`, ...) and shell keywords (`if`, `then`, `do`, `!`, ...), with `gh` and
 * `git` named by their basename (`/opt/homebrew/bin/gh`).
 */
export function unwrap(argv) {
	return unwrapWith(argv).argv;
}

/** Like unwrap, also giving the names of the wrappers it removed, in `via`. */
function unwrapWith(argv) {
	let a = argv;
	const via = new Set();
	for (;;) {
		const name = basename(a[0] ?? "");
		let i = 1;
		const w = Object.hasOwn(WRAPPERS, name) ? WRAPPERS[name] : null;
		if (w) {
			via.add(name);
			while (i < a.length) {
				const word = a[i];
				if (word === "--") {
					i++;
					break;
				}
				if (word.startsWith("-")) i += w.values?.includes(word) ? 2 : 1;
				else if (w.assignments && /^[A-Za-z_][A-Za-z0-9_]*=/.test(word)) i++;
				else break;
			}
			i += w.positionals ?? 0;
		} else if (!KEYWORDS.has(a[0])) break;
		a = a.slice(i);
	}
	const name = basename(a[0] ?? "");
	return {
		argv: ["gh", "git", ...SHELLS].includes(name) ? [name, ...a.slice(1)] : a,
		via,
	};
}

/**
 * Classify a Bash command line into the pipeline events it contains, in order.
 * Each is `{ kind, ... }` with kind push | ready | create | copilot | arm. A `cd <dir>` earlier in
 * the line moves the directory of later commands: push events carry it in `cwd` (null: the
 * session's cwd), ready, create and copilot events only when it is set. A `gh pr ready` that
 * `xargs` runs takes its PR from stdin, so its event has `stdin: true` and the gate denies it.
 * Here-document bodies are data, except on a line where a shell reads stdin (`cat <<EOF | bash`):
 * then their `gh pr ready` commands are events too.
 */
export function classify(command, startDir = null) {
	const events = [];
	let dir = startDir;
	let stdinShell = false; // a shell on the line reads its commands from stdin
	for (const { argv: raw, subs, words } of commands(command)) {
		// A substitution runs before its command. Its text is best effort (see tokenize), so it
		// gives only what the ready gate must see, never a push or a wait.
		for (const sub of subs)
			events.push(
				...classify(sub, dir).filter((e) => e.kind === "ready" && !e.undo),
			);
		if (!words) continue;
		const unwrapped = unwrapWith(raw);
		const via = unwrapped.via;
		const argv =
			unwrapped.argv[0] === "gh" ? ghArgv(unwrapped.argv) : unwrapped.argv;
		if (SHELLS.has(argv[0])) {
			// `bash -c "<command>"` runs a command line of its own, in a subshell.
			const c = argv.findIndex((a, i) => i > 0 && /^-[a-z]*c[a-z]*$/.test(a));
			if (c > 0 && argv[c + 1] !== undefined) {
				events.push(...classify(argv[c + 1], dir));
				continue;
			}
			// `bash script.sh`: the gate reads the script when it exists, and denies a ready in it.
			const script = argv.slice(1).find((a) => !a.startsWith("-"));
			if (script !== undefined) {
				let text = "";
				try {
					text = readFileSync(resolve(dir ?? process.cwd(), script), "utf8");
				} catch {}
				if (mentionsReady(text))
					events.push({ kind: "ready", pr: null, opaque: true, undo: false });
				continue;
			}
			stdinShell = true;
			continue;
		}
		if (argv[0] === "eval") {
			// `eval "<command>"` runs its words joined as a command line.
			events.push(...classify(argv.slice(1).join(" "), dir));
			continue;
		}
		if (
			argv[0] === "gh" &&
			argv[1] === "api" &&
			argv.some((a) => /markPullRequestReadyForReview/.test(a))
		) {
			// The GraphQL way out of draft: the gate cannot tell which PR, so it denies it.
			events.push({ kind: "ready", pr: null, api: true, undo: false });
			continue;
		}
		if (argv[0] === "cd") {
			const target = argv.find((a, i) => i > 0 && !a.startsWith("-"));
			if (target !== undefined) dir = chdir(dir, target);
			else if (argv.length === 1) dir = homedir();
			continue;
		}
		const at = dir ? { cwd: dir } : {};
		const push = gitPush(argv);
		if (push) {
			events.push({
				kind: "push",
				...push,
				cwd: push.cwd ? chdir(dir, push.cwd) : dir,
			});
			continue;
		}
		if (argv[0] === "gh" && argv[1] === "pr") {
			const args = argv.slice(3);
			if (argv[2] === "ready")
				events.push({
					kind: "ready",
					pr: prArg(args),
					undo: args.includes("--undo"),
					...(via.has("xargs") ? { stdin: true } : {}),
					...repoOf(args),
					...at,
				});
			else if (argv[2] === "create") {
				const head = flagValues(args, "--head")[0] ?? flagValues(args, "-H")[0];
				events.push({
					kind: "create",
					draft: args.includes("--draft") || args.includes("-d"),
					...(head ? { head } : {}),
					...at,
				});
			} else if (
				argv[2] === "edit" &&
				flagValues(args, "--add-reviewer").some((r) => /^@?copilot$/i.test(r))
			)
				events.push({ kind: "copilot", pr: prArg(args), ...at });
			continue;
		}
		const script = argv.findIndex((w) => /(^|\/)pr-pipeline\.mjs$/.test(w));
		if (
			script >= 0 &&
			argv[script + 1] === "arm" &&
			["ci", "copilot"].includes(argv[script + 2])
		) {
			const pr = Number(argv[script + 3]);
			const since = Number(argv[argv.indexOf("--since", script) + 1]);
			// `arm ci <PR> --sha <full SHA>`: the commit an agent pushed, which GitHub may not show yet.
			const sha = argv.includes("--sha")
				? argv[argv.indexOf("--sha", script) + 1]?.toLowerCase()
				: undefined;
			if (Number.isInteger(pr) && pr > 0)
				events.push({
					kind: "arm",
					stage: argv[script + 2],
					pr,
					...(argv.includes("--since") && since > 0 ? { since } : {}),
					...(argv[script + 2] === "ci" && /^[0-9a-f]{40}$/.test(sha ?? "")
						? { sha }
						: {}),
				});
		}
	}
	// A here-document a shell reads runs as commands: the ready gate must see them. A shell that
	// reads a pipe or a here-string (`echo 'gh pr ready 7' | bash`, `bash <<< …`) gets text the
	// gate cannot take apart: when the line looks like it marks a PR ready, the gate denies it.
	if (stdinShell) {
		let seen = false;
		for (const t of tokenize(command))
			if (t.heredoc !== undefined)
				for (const e of classify(t.heredoc, dir))
					if (e.kind === "ready" && !e.undo) {
						events.push(e);
						seen = true;
					}
		if (!seen && mentionsReady(command))
			events.push({ kind: "ready", pr: null, opaque: true, undo: false });
	}
	// A substitution may also show up as a command of its own (`"$(a "$(gh pr ready 7)")"`): one
	// ready event per PR is enough for the gate.
	const seenReady = new Set();
	return events.filter((e) => {
		if (e.kind !== "ready") return true;
		const key = JSON.stringify(e);
		if (seenReady.has(key)) return false;
		seenReady.add(key);
		return true;
	});
}

/**
 * The branches a `git push` updates: one `{ branch, source }` per refspec, in order (branch null:
 * the current branch). Tags and deletes are not branch updates and are left out; an `--all` or
 * `--mirror` push gives none, and so does a dry run (`--dry-run`, `-n`), which updates nothing.
 */
export function pushTargets(args) {
	if (
		args.some(
			(a) =>
				["--all", "--mirror", "--delete", "--dry-run"].includes(a) ||
				/^-[a-zA-Z]*[dn][a-zA-Z]*$/.test(a), // `-d`, `-n`, or a bundle like `-nv`
		)
	)
		return [];
	const positional = [];
	for (let i = 0; i < args.length; i++) {
		if (args[i].startsWith("-")) {
			if (
				["-o", "--push-option", "--repo", "--receive-pack", "--exec"].includes(
					args[i],
				)
			)
				i++;
			continue;
		}
		positional.push(args[i]);
	}
	const refspecs = positional.slice(1);
	// `git push --tags` with no refspec pushes the tags only.
	if (refspecs.length === 0)
		return args.includes("--tags") ? [] : [{ branch: null, source: "HEAD" }];
	const targets = [];
	for (const refspec of refspecs) {
		const spec = refspec.replace(/^\+/, "");
		if (spec.startsWith(":")) continue;
		const [src, dst = src] = spec.split(":");
		if (dst.startsWith("refs/tags/")) continue;
		const branch = dst.replace(/^refs\/heads\//, "");
		targets.push({ branch: branch === "HEAD" ? null : branch, source: src });
	}
	return targets;
}

// ---------------------------------------------------------------------------------------------
// Decisions over GitHub state (pure)

/**
 * Copilot's review of the PR submitted at or after `since` (ms), the time of the request, or
 * undefined. A review from before the request is never its answer. No slack for clock skew: a
 * review takes minutes, far more than any skew.
 */
export function copilotReview(reviews, since) {
	return reviews.find(
		(r) => r.user?.login === COPILOT_BOT && Date.parse(r.submitted_at) >= since,
	);
}

/** The time (ms) of the latest Copilot review request in a PR's timeline events, or null. */
export function copilotRequestedAt(events) {
	const times = events
		.filter(
			(e) =>
				e.event === "review_requested" &&
				/copilot/i.test(e.requested_reviewer?.login ?? ""),
		)
		.map((e) => Date.parse(e.created_at));
	return times.length ? Math.max(...times) : null;
}

/** The verdict line of a Copilot review body (`### 🟡 Changes recommended`), if any. */
export function copilotVerdict(body = "") {
	const m = body.match(/^###\s+(.+)$/m);
	return m ? m[1].trim() : "no verdict line";
}

/** Counts of open and done tasks in a tasks.md. */
export function taskCounts(text) {
	return {
		open: (text.match(/^\s*- \[ \]/gm) ?? []).length,
		done: (text.match(/^\s*- \[[xX]\]/gm) ?? []).length,
	};
}

/** The OpenSpec change names a list of changed paths touches (not archived ones). */
export function touchedChanges(paths) {
	const names = new Set();
	for (const p of paths) {
		const m = p.match(/^openspec\/changes\/([^/]+)\//);
		if (m && m[1] !== "archive") names.add(m[1]);
	}
	return [...names];
}

/** Whether green CI should prompt a finalize suggestion (D11). */
export function shouldNudge({ isDraft, entries, changes, suggestedSha, head }) {
	if (!isDraft || suggestedSha === head) return false;
	if (entries.some((e) => e.stage === "internal")) return false;
	if (changes.length === 0) return false;
	return changes.every(
		(c) => c.tasks && c.tasks.open === 0 && c.tasks.done > 0,
	);
}

/** Whether a lock file's content is still live. */
export function lockLive(content, now) {
	try {
		const lock = JSON.parse(content);
		return now - Date.parse(lock.at) < LOCK_TTL_MS ? lock : null;
	} catch {
		return null;
	}
}

// ---------------------------------------------------------------------------------------------
// I/O

const run = (cmd, args, cwd, timeout = 120_000) =>
	execFileSync(cmd, args, {
		cwd,
		encoding: "utf8",
		stdio: ["ignore", "pipe", "pipe"],
		maxBuffer: 64 * 1024 * 1024,
		timeout,
	});
const tryRun = (cmd, args, cwd, timeout) => {
	try {
		return run(cmd, args, cwd, timeout);
	} catch (err) {
		return err.stdout ?? null;
	}
};
const ghJson = (args, cwd, timeout) => {
	const out = tryRun("gh", args, cwd, timeout);
	try {
		return out?.trim() ? JSON.parse(out) : null;
	} catch {
		return null;
	}
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * The directory a long wait runs from: the clone's main worktree. A wait can outlive the worktree
 * the push came from (an agent's or a scratch worktree is often removed right after pushing), and
 * every `gh` and `git` call in a removed directory fails with ENOENT. Falls back to `cwd`.
 */
export function waitHome(cwd) {
	const common = tryRun(
		"git",
		["rev-parse", "--path-format=absolute", "--git-common-dir"],
		cwd,
	)?.trim();
	if (!common) return cwd;
	return common.endsWith("/.git") ? common.slice(0, -"/.git".length) : cwd;
}

function stateDir(cwd) {
	const common = run(
		"git",
		["rev-parse", "--path-format=absolute", "--git-common-dir"],
		cwd,
	).trim();
	const dir = join(common, "pr-pipeline");
	mkdirSync(dir, { recursive: true });
	return dir;
}

const PR_FIELDS =
	"number,state,isDraft,headRefOid,headRefName,baseRefName,labels,url";

/** The open PR for a number or branch, or null (none, closed, or `gh` failed). */
function prView(selector, cwd, timeout) {
	const args = ["pr", "view", "--json", PR_FIELDS];
	if (selector) args.splice(2, 0, String(selector));
	const pr = ghJson(args, cwd, timeout);
	return pr && pr.state === "OPEN" ? pr : null;
}

/** Like prView for a known PR number, but throws when `gh` fails instead of returning null. */
function prViewStrict(number, cwd) {
	const pr = JSON.parse(
		run("gh", ["pr", "view", String(number), "--json", PR_FIELDS], cwd),
	);
	return pr.state === "OPEN" ? pr : null;
}

/** The PR's checks; [] when GitHub reports none; throws when `gh` fails. */
function prChecks(number, cwd) {
	const args = ["pr", "checks", String(number)];
	args.push("--json", "name,bucket,link,workflow");
	try {
		return JSON.parse(run("gh", args, cwd));
	} catch (err) {
		// `gh pr checks` exits non-zero for failing or pending checks, with the JSON on stdout.
		if (err.stdout?.trim()) return JSON.parse(err.stdout);
		if (/no checks reported/.test(`${err.stderr ?? ""}${err.stdout ?? ""}`))
			return [];
		throw err;
	}
}

const gitIsAncestor = (cwd) => (older, newer) => {
	try {
		run("git", ["merge-base", "--is-ancestor", older, newer], cwd);
		return true;
	} catch {
		return false;
	}
};

const optedOut = (pr) => pr.labels?.some((l) => l.name === OPT_OUT_LABEL);
const short = (sha) => sha.slice(0, 8);
const currentBranch = (cwd) =>
	tryRun("git", ["symbolic-ref", "--short", "-q", "HEAD"], cwd)?.trim() || null;

function changesWithTasks(pr, cwd) {
	const paths = (
		tryRun("gh", ["pr", "diff", String(pr.number), "--name-only"], cwd) ?? ""
	)
		.split("\n")
		.filter(Boolean);
	return touchedChanges(paths).map((name) => {
		const text = tryRun(
			"git",
			["show", `${pr.headRefOid}:openspec/changes/${name}/tasks.md`],
			cwd,
		);
		return { name, tasks: text ? taskCounts(text) : null };
	});
}

// ---------------------------------------------------------------------------------------------
// Events

/**
 * Wait for CI on `sha` of PR `number`. Returns `{ code, message }`. `view` returns the open PR or
 * null (closed), `checks` the check list; either throws when `gh` fails, and the wait polls again,
 * up to MAX_GH_ERRORS failures in a row.
 */
/**
 * One CI wait per PR: the latest wait to start claims the PR, and an older one ends at its next poll.
 * `claim` holds the claim (a file in the state dir; tests pass their own). Without one, every wait
 * owns its PR.
 */
export function fileClaim(home, number) {
	const file = join(stateDir(home), `${number}.ci-wait`);
	const id = `${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}`;
	const read = () => {
		try {
			return JSON.parse(readFileSync(file, "utf8"));
		} catch {
			return null;
		}
	};
	return {
		take: (sha) => writeFileSync(file, `${JSON.stringify({ id, sha })}\n`),
		mine: () => (read()?.id ?? id) === id,
		release: () => {
			if (read()?.id === id) rmSync(file, { force: true });
		},
	};
}
const ownClaim = { take() {}, mine: () => true, release() {} };

export async function ciWait({
	number,
	sha: pushed,
	cwd,
	now = Date.now,
	poll = sleep,
	view = prViewStrict,
	checks,
	nudge,
	finalizing,
	isAncestor = gitIsAncestor(cwd),
	claim = ownClaim,
}) {
	claim.take(pushed);
	try {
		return await watchCi({
			number,
			sha: pushed,
			cwd,
			now,
			poll,
			view,
			checks,
			nudge,
			finalizing,
			isAncestor,
			claim,
		});
	} finally {
		claim.release();
	}
}

async function watchCi({
	number,
	sha: pushed,
	cwd,
	now,
	poll,
	view,
	checks,
	nudge,
	finalizing,
	isAncestor,
	claim,
}) {
	let sha = pushed;
	const started = now(); // the deadline runs from the first start, within the hook's timeout
	let since = started; // the grace for GitHub to show the head and its checks
	const getChecks = checks ?? (() => prChecks(number, cwd));
	// A finalizing session waits for this wait's verdict, so it is told when there is none.
	const stalled = (why) =>
		finalizing?.(number)
			? {
					code: 2,
					message: `[pr-pipeline] Stopped waiting for CI on PR #${number} at ${short(sha)} while it is being finalized: ${why}. Check \`gh pr checks ${number}\`; when CI is running, re-arm with \`node .claude/hooks/pr-pipeline.mjs arm ci ${number}\`. Do not mark it ready until CI is green.`,
				}
			: { code: 0, message: why };
	let errors = 0;
	while (now() - started < CI_DEADLINE_MS) {
		await poll(POLL_MS);
		// A newer wait for this PR (a later push, an `arm`) took over.
		if (!claim.mine())
			return { code: 0, message: `another wait watches PR #${number}` };
		let pr;
		let list;
		try {
			pr = view(number, cwd);
			if (pr && !optedOut(pr) && pr.headRefOid === sha) list = getChecks();
			errors = 0;
		} catch (err) {
			if (++errors < MAX_GH_ERRORS) continue;
			return {
				code: 2,
				message: `[pr-pipeline] Stopped waiting for CI on PR #${number} at ${short(sha)}: \`gh\` failed ${errors} times in a row (${String(err.message).split("\n")[0]}). Check \`gh pr checks ${number}\` yourself, and start pr-ci-fixer if it failed.`,
			};
		}
		if (!pr || optedOut(pr))
			return { code: 0, message: "PR closed or opted out" };
		if (pr.headRefOid !== sha) {
			// GitHub may not show the push yet: an older head is lag, anything else is a newer push.
			if (isAncestor(pr.headRefOid, sha) && now() - since < NO_CHECKS_GRACE_MS)
				continue;
			// A newer push that no wait claimed (made outside this session, or an agent's push whose
			// `arm` line was not run): watch it instead of ending without a word.
			sha = pr.headRefOid;
			since = now();
			claim.take(sha);
			continue;
		}
		const ci = ciState(list);
		if (ci.state === "pending") continue;
		if (ci.state === "none") {
			if (now() - since < NO_CHECKS_GRACE_MS) continue;
			return stalled("no CI checks were reported");
		}
		if (ci.state === "cancelled") {
			const list = ci.cancelled
				.map(
					(c) =>
						`- ${c.workflow ? `${c.workflow} / ` : ""}${c.name}: ${c.link}`,
				)
				.join("\n");
			// No result is not green: tell a finalizing session, which waits for green CI.
			return finalizing?.(number)
				? {
						code: 2,
						message: `[pr-pipeline] CI was cancelled on PR #${number} at ${short(sha)}, so it is not green:\n${list}\nDo not mark it ready. Re-run the cancelled workflows (\`gh run rerun <run-id>\`), then run \`node .claude/hooks/pr-pipeline.mjs arm ci ${number}\`.`,
					}
				: { code: 0, message: "CI cancelled" };
		}
		if (ci.state === "fail") {
			const list = ci.failed
				.map(
					(c) =>
						`- ${c.workflow ? `${c.workflow} / ` : ""}${c.name}: ${c.link}`,
				)
				.join("\n");
			return {
				code: 2,
				message: `[pr-pipeline] CI failed on PR #${number} at ${short(sha)}:\n${list}\nStart the pr-ci-fixer agent in the background for PR #${number} at ${sha} (see the pr-pipeline skill).`,
			};
		}
		if (finalizing?.(number))
			return {
				code: 2,
				message: `[pr-pipeline] CI is green on PR #${number} at ${short(sha)} while it is being finalized. Continue the finalize procedure (pr-pipeline skill): mark it ready if \`node scripts/pr-ledger.mjs ready ${number}\` passes.`,
			};
		// The finalize suggestion is a nicety: an error in it (a `gh` failure) means no suggestion.
		let n = null;
		try {
			n = nudge ? nudge(pr) : null;
		} catch {}
		if (n) return { code: 2, message: n };
		return { code: 0, message: "CI green" };
	}
	return stalled(`CI did not finish within ${CI_DEADLINE_MS / 60_000} minutes`);
}

/** Wait for Copilot's review of PR `number`, requested at `since`. */
export async function copilotWait({
	number,
	cwd,
	since,
	now = Date.now,
	poll = sleep,
	view = prViewStrict,
	reviews,
}) {
	const getReviews =
		reviews ??
		(() =>
			ghJson(
				[
					"api",
					"--paginate",
					"--slurp",
					`repos/{owner}/{repo}/pulls/${number}/reviews?per_page=100`,
				],
				cwd,
			)?.flat() ?? []);
	// Look before checking the deadline, and look at once: a re-armed wait for an old request
	// may find its review already there.
	for (let first = true; ; first = false) {
		if (!first) {
			if (now() - since >= COPILOT_DEADLINE_MS) break;
			await poll(POLL_MS);
		}
		let pr;
		try {
			pr = view(number, cwd);
		} catch {
			pr = undefined; // a `gh` error: keep waiting
		}
		if (pr === null || (pr && optedOut(pr)))
			return { code: 0, message: "PR closed or opted out" };
		const review = copilotReview(getReviews(), since);
		if (review)
			return {
				code: 2,
				message: `[pr-pipeline] Copilot reviewed PR #${number} at ${short(review.commit_id)} (review ${review.id}): ${copilotVerdict(review.body)}.\nStart the pr-review-fixer agent in the background, stage copilot, for PR #${number}, review ${review.id} (see the pr-pipeline skill).`,
			};
	}
	return {
		code: 2,
		message: `[pr-pipeline] No Copilot review on PR #${number} within ${COPILOT_DEADLINE_MS / 60_000} minutes of the request. Tell the developer; do not re-request automatically.`,
	};
}

function nudgeFor(cwd) {
	return (pr) => {
		const dir = stateDir(cwd);
		const marker = join(dir, `${pr.number}.suggested`);
		const suggestedSha = existsSync(marker)
			? readFileSync(marker, "utf8").trim()
			: null;
		const { ledger } = readLedger(pr.number);
		const changes = changesWithTasks(pr, cwd);
		if (
			!shouldNudge({
				isDraft: pr.isDraft,
				entries: ledger.entries,
				changes,
				suggestedSha,
				head: pr.headRefOid,
			})
		)
			return null;
		writeFileSync(marker, `${pr.headRefOid}\n`);
		return `[pr-pipeline] CI is green on draft PR #${pr.number} at ${short(pr.headRefOid)}, and every task of ${changes.map((c) => c.name).join(", ")} is checked. It looks ready to finalize. Suggest to the developer, in one line, that they run /pr-pipeline finalize. Do not start it yourself.`;
	};
}

/**
 * Run independent waits together. Resolves with the first result that wakes the session (code 2),
 * telling the session how to re-arm the waits still running, since one hook run wakes it once;
 * or with code 0 when every wait ends silently. `jobs`: `{ arm, run }`, `arm` the re-arm command.
 */
export function firstWake(jobs) {
	if (!jobs.length) return Promise.resolve({ code: 0 });
	return new Promise((done) => {
		const running = new Set(jobs);
		for (const job of jobs)
			job.run().then(
				(r) => finish(job, r),
				(err) =>
					finish(job, { code: 0, message: `wait failed: ${err.message}` }),
			);
		function finish(job, r) {
			if (!running.has(job)) return;
			running.delete(job);
			if (r.code === 2) {
				const rest = [...running];
				running.clear();
				done({
					code: 2,
					message: rest.length
						? `${r.message}\nThe same command also started ${rest.length === 1 ? "a wait" : "waits"} that ${rest.length === 1 ? "is" : "are"} still running; re-arm by running: ${rest.map((j) => `\`${j.arm}\``).join(", ")}`
						: r.message,
				});
			} else if (running.size === 0) done({ code: 0, message: r.message });
		}
	});
}

const ARM = "node .claude/hooks/pr-pipeline.mjs arm";

const safeId = (id) => String(id).replace(/[^A-Za-z0-9_-]/g, "_");

/** When pre-bash saw this Bash call start (ms), or null; the marker is removed. */
export function commandStart(input, cwd) {
	if (!input.tool_use_id) return null;
	try {
		const file = join(
			stateDir(cwd),
			`copilot-start-${safeId(input.tool_use_id)}`,
		);
		const at = Number(readFileSync(file, "utf8"));
		rmSync(file, { force: true });
		return at > 0 ? at : null;
	} catch {
		return null;
	}
}

async function onWait(input) {
	const cwd = input.cwd;
	const jobs = [];
	const seen = new Set();
	for (const ev of classify(input.tool_input?.command ?? "")) {
		const where = ev.cwd ? resolve(cwd, ev.cwd) : cwd;
		const home = waitHome(where);
		if (
			ev.kind === "push" ||
			ev.kind === "create" ||
			(ev.kind === "arm" && ev.stage === "ci")
		) {
			// One wait per PR: every branch a push updates may have one. A new PR's first CI starts
			// with `gh pr create`, often a command after the push, which found no PR yet.
			const armed = (pr) => {
				if (pr && ev.sha) pr.pushed = ev.sha; // `arm ci --sha`: the commit an agent pushed
				return pr;
			};
			const prs =
				ev.kind === "arm"
					? [armed(prView(ev.pr, where))]
					: ev.kind === "create"
						? [prView(ev.head ?? currentBranch(where), where)]
						: pushTargets(ev.args).map((target) => {
								const pr = prView(target.branch ?? currentBranch(where), where);
								if (pr)
									pr.pushed = tryRun(
										"git",
										[
											"rev-parse",
											"--verify",
											"-q",
											`${target.source}^{commit}`,
										],
										where,
									)?.trim();
								return pr;
							});
			for (const pr of prs) {
				if (!pr || optedOut(pr) || seen.has(`ci ${pr.number}`)) continue;
				seen.add(`ci ${pr.number}`);
				const sha = pr.pushed || pr.headRefOid;
				jobs.push({
					arm: `${ARM} ci ${pr.number} --sha ${sha}`,
					run: () =>
						ciWait({
							number: pr.number,
							sha,
							cwd: home,
							claim: fileClaim(home, pr.number),
							nudge: nudgeFor(home),
							finalizing: (n) =>
								existsSync(join(stateDir(home), `${n}.finalizing`)),
						}),
				});
			}
		} else if (
			ev.kind === "copilot" ||
			(ev.kind === "arm" && ev.stage === "copilot")
		) {
			const pr = prView(ev.pr ?? currentBranch(where), where);
			if (!pr || optedOut(pr) || seen.has(`copilot ${pr.number}`)) continue;
			seen.add(`copilot ${pr.number}`);
			// A request in this command: from when the command started (recorded by pre-bash), so a
			// review that lands before the command ends still counts. `arm copilot` without
			// --since waits for an earlier request: take its time from the PR's timeline.
			const since =
				ev.since ??
				(ev.kind === "copilot" ? commandStart(input, cwd) : null) ??
				(ev.kind === "arm"
					? copilotRequestedAt(
							ghJson(
								[
									"api",
									"--paginate",
									"--slurp",
									`repos/{owner}/{repo}/issues/${pr.number}/timeline?per_page=100`,
								],
								where,
							)?.flat() ?? [],
						)
					: null) ??
				Date.now();
			jobs.push({
				arm: `${ARM} copilot ${pr.number} --since ${since}`,
				run: () => copilotWait({ number: pr.number, cwd: home, since }),
			});
		}
	}
	return firstWake(jobs);
}

function onPostBash(input) {
	const events = classify(input.tool_input?.command ?? "");
	if (events.some((e) => e.kind === "create" && !e.draft))
		return {
			context:
				"[pr-pipeline] This repository opens PRs as drafts, and they stay drafts through the internal and Copilot reviews (AGENTS.md). Convert the PR you just opened with `gh pr ready --undo <PR>`. When the work is done, suggest /pr-pipeline finalize to the developer.",
		};
	return null;
}

/** Time the post-bash-failure hook may use, well below its 30 s timeout in .claude/settings.json. */
export const POST_FAILURE_BUDGET_MS = 20_000;

/**
 * A failed Bash call fires PostToolUseFailure, not PostToolUse, so the `wait` hook never sees it;
 * yet a push or a Copilot request earlier in the command may have gone through (`git push &&
 * false`). Returns context asking the model to run the matching `arm` lines, or null. Quick and
 * synchronous: it never waits itself.
 */
function onPostBashFailure(
	input,
	deadline = Date.now() - process.uptime() * 1000 + POST_FAILURE_BUDGET_MS,
) {
	const cwd = input.cwd;
	const left = () => Math.min(8_000, deadline - Date.now());
	const lines = [];
	for (const ev of classify(input.tool_input?.command ?? "")) {
		if (left() < 1000) break;
		const where = ev.cwd ? resolve(cwd, ev.cwd) : cwd;
		if (ev.kind === "push") {
			for (const target of pushTargets(ev.args)) {
				if (left() < 1000) break;
				const branch = target.branch ?? currentBranch(where);
				if (!branch) continue;
				const pushed = tryRun(
					"git",
					["rev-parse", "--verify", "-q", `${target.source}^{commit}`],
					where,
				)?.trim();
				const remote = tryRun(
					"git",
					["ls-remote", "origin", `refs/heads/${branch}`],
					where,
					left(),
				)
					?.trim()
					.split(/\s/)[0];
				if (!pushed || remote !== pushed || left() < 1000) continue;
				const pr = prView(branch, where, left());
				if (pr && !optedOut(pr))
					lines.push(
						`- the push of ${short(pushed)} to ${branch} landed: run \`${ARM} ci ${pr.number} --sha ${pushed}\``,
					);
			}
		} else if (ev.kind === "copilot") {
			const pr = prView(ev.pr ?? currentBranch(where), where, left());
			if (!pr || optedOut(pr)) continue;
			const since = commandStart(input, cwd);
			lines.push(
				`- if the Copilot request for PR #${pr.number} went through (\`gh pr view ${pr.number} --json reviewRequests\` lists Copilot, or it already reviewed), run \`${ARM} copilot ${pr.number}${since ? ` --since ${since}` : ""}\``,
			);
		}
	}
	return lines.length
		? {
				context: `[pr-pipeline] This Bash call failed, so no wait started, but part of it went through:\n${lines.join("\n")}`,
			}
		: null;
}

/**
 * Time the pre-bash hook may use, from the start of the process: below the hook's 60 s timeout in
 * .claude/settings.json, because Claude Code runs the command anyway when the hook is killed.
 */
export const PRE_BASH_BUDGET_MS =
	Number(process.env.GIANO_PR_PIPELINE_PRE_BASH_MS) || 50_000; // the env knob is for tests

function onPreBash(
	input,
	deadline = Date.now() - process.uptime() * 1000 + PRE_BASH_BUDGET_MS,
) {
	const cwd = input.cwd;
	const events = classify(input.tool_input?.command ?? "");
	// The gate reads the PR's head on GitHub before the command runs; a push earlier in the same
	// command would change that head after the check, so the two must be separate calls.
	const push = events.findIndex((e) => e.kind === "push");
	if (
		process.env.GIANO_PR_PIPELINE !== "off" &&
		push >= 0 &&
		events.some((e, i) => i > push && e.kind === "ready" && !e.undo)
	)
		return {
			deny: "[pr-pipeline] Run `gh pr ready` as a command of its own, after the push: the ready gate checks the PR's head on GitHub before the command runs, and this push changes it.",
		};
	// A Copilot request: remember when the command started, so the wait counts reviews from then.
	// Only the main session's: a subagent's request starts no wait, so nothing would remove it.
	if (
		input.tool_use_id &&
		!input.agent_id &&
		events.some((e) => e.kind === "copilot")
	)
		try {
			writeFileSync(
				join(stateDir(cwd), `copilot-start-${safeId(input.tool_use_id)}`),
				`${Date.now()}\n`,
			);
		} catch {}
	for (const ev of events) {
		const where = ev.cwd ? resolve(cwd, ev.cwd) : cwd;
		if (ev.kind === "ready" && !ev.undo) {
			if (process.env.GIANO_PR_PIPELINE === "off") continue;
			if (ev.api)
				return {
					deny: "[pr-pipeline] Mark a PR ready with `gh pr ready <PR number>` as a command of its own, so the ready gate can check it, not through `gh api`.",
				};
			if (ev.opaque)
				return {
					deny: "[pr-pipeline] This command marks a PR ready through a shell that reads its commands from a pipe, a here-string or a script, so the ready gate cannot check it. Run `gh pr ready <PR number>` as a command of its own.",
				};
			if (ev.stdin)
				return {
					deny: "[pr-pipeline] Cannot tell which PR `gh pr ready` marks ready when `xargs` gives its arguments. Run it with the PR number, as a command of its own.",
				};
			// Unlike the waits, the gate fails closed: a check that errors or
			// cannot finish in time denies `gh pr ready` with the reason.
			const deny = readyGate(
				ev.pr ?? currentBranch(where),
				where,
				deadline - Date.now(),
				ev.repo,
			);
			if (deny) return { deny };
		}
	}
	return null;
}

/**
 * After a push, publish each pushed commit's local CI result as one informational `local-ci`
 * commit status (openspec slim-local-ci D4). Only a stamp of the current runner (version 2) counts.
 */
export function statusesFor(stamp) {
	if (stamp?.version !== 2) return [];
	const jobs = (stamp.jobs ?? []).map((j) => j.id);
	return [
		{
			context: "local-ci",
			state: "success",
			description: `Local run passed: ${jobs.length} job(s)`.slice(0, 140),
		},
	];
}

/** Time the post-bash hook may spend posting statuses, below its 30 s timeout in .claude/settings.json. */
export const POST_BASH_BUDGET_MS = 20_000;

/**
 * Post the local CI status of every commit a push in the command updated a branch to. Each step
 * stops at `deadline`, so the hook ends before Claude Code kills it. Returns one
 * `{ sha, stamp, posted, failed }` per commit it looked at (`stamp`: whether a stamp was found;
 * `failed`: `{ context, error }`), for `publish-local-ci`.
 */
function postLocalCiStatus(
	input,
	deadline = Date.now() - process.uptime() * 1000 + POST_BASH_BUDGET_MS,
) {
	const results = [];
	const left = () => Math.min(8_000, deadline - Date.now());
	for (const ev of classify(input.tool_input?.command ?? "")) {
		if (ev.kind !== "push") continue;
		const where = ev.cwd ? resolve(input.cwd, ev.cwd) : input.cwd;
		const top = tryRun("git", ["rev-parse", "--show-toplevel"], where)?.trim();
		const runner = top && join(top, "scripts", "ci-local.mjs");
		if (!runner || !existsSync(runner)) continue;
		for (const target of pushTargets(ev.args)) {
			if (left() < 1000) return results;
			const sha = tryRun(
				"git",
				["rev-parse", "--verify", "-q", `${target.source}^{commit}`],
				where,
			)?.trim();
			if (!sha) continue;
			const result = { sha, stamp: null, posted: [], failed: [] };
			results.push(result);
			let stamp = null;
			if (left() < 1000) return results;
			const r = spawnSync(
				process.execPath,
				[runner, "verify", "--rev", sha, "--json"],
				{ cwd: where, encoding: "utf8", timeout: left() },
			);
			if (r.status === 0)
				try {
					stamp = JSON.parse(r.stdout);
				} catch {}
			result.stamp = !!stamp;
			for (const st of statusesFor(stamp)) {
				if (left() < 1000) return results;
				try {
					run(
						"gh",
						[
							"api",
							"-X",
							"POST",
							`repos/{owner}/{repo}/statuses/${sha}`,
							"-f",
							`state=${st.state}`,
							"-f",
							`context=${st.context}`,
							"-f",
							`description=${st.description}`,
						],
						where,
						left(),
					);
					result.posted.push(st.context);
				} catch (err) {
					result.failed.push({ context: st.context, error: firstLine(err) });
				}
			}
		}
	}
	return results;
}

export const READY_CHECK_MS = 40_000;
const LEDGER_SCRIPT = fileURLToPath(
	new URL("../../scripts/pr-ledger.mjs", import.meta.url),
);

/**
 * The reason to deny `gh pr ready` for a PR number or branch, or null to allow it, within
 * `budget` ms.
 */
function readyGate(selector, cwd, budget = PRE_BASH_BUDGET_MS, repo = null) {
	if (/[$`]/.test(String(selector ?? "")))
		return `[pr-pipeline] Cannot tell which PR \`gh pr ready ${selector}\` marks ready: the shell expands it only when the command runs. Run it with the PR number.`;
	const started = Date.now();
	const left = () => budget - (Date.now() - started);
	if (left() < 10_000)
		return `[pr-pipeline] Not enough time left in the hook to check that the PR may be marked ready. Run \`gh pr ready\` as a command of its own.`;
	// The ledger and the lookup below are this repository's: a PR of another one cannot be checked.
	if (repo) {
		let here = null;
		try {
			here = normalizeRepo(
				execFileSync(
					"gh",
					["repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner"],
					{
						cwd,
						encoding: "utf8",
						stdio: ["ignore", "pipe", "pipe"],
						timeout: Math.min(10_000, left() - 5_000),
					},
				),
			);
		} catch (err) {
			return `[pr-pipeline] Could not look up this repository to check \`gh pr ready\` for ${repo}: ${firstLine(err)}. Run \`gh pr ready <PR number>\` without \`-R\` in a checkout of the PR's repository.`;
		}
		if (here !== repo)
			return `[pr-pipeline] The ready gate checks the PRs of ${here} only, and this command marks a PR of ${repo} ready. Run \`gh pr ready <PR number>\` in a checkout of ${repo}.`;
	}
	let pr;
	try {
		pr = JSON.parse(
			execFileSync(
				"gh",
				[
					"pr",
					"view",
					...(selector ? [String(selector)] : []),
					"--json",
					PR_FIELDS,
				],
				{
					cwd,
					encoding: "utf8",
					stdio: ["ignore", "pipe", "pipe"],
					timeout: Math.min(15_000, left() - 5_000),
				},
			),
		);
	} catch (err) {
		if (/no pull requests? found/i.test(err.stderr ?? ""))
			return `[pr-pipeline] Found no PR for ${selector ? `\`${selector}\`` : "the current branch"}, so the ready gate cannot check it. Run \`gh pr ready <PR number>\`.`;
		return `[pr-pipeline] Could not look up the PR to check that it may be marked ready: ${firstLine(err)}. Try again, or ask the developer.`;
	}
	if (pr.state !== "OPEN" || optedOut(pr)) return null;
	const limit = Math.min(READY_CHECK_MS, left() - 1_000);
	const r = spawnSync(
		process.execPath,
		[LEDGER_SCRIPT, "ready", String(pr.number)],
		{
			cwd,
			encoding: "utf8",
			timeout: limit,
		},
	);
	if (r.status === 0) return null;
	if (r.status === 1) {
		const missing = r.stdout.split("\n").filter((l) => l.startsWith("- "));
		return `[pr-pipeline] PR #${pr.number} stays a draft; not covered yet:\n${missing.join("\n")}\nRun /pr-pipeline finalize, or ask the developer.`;
	}
	const why =
		r.error?.code === "ETIMEDOUT" || r.signal
			? `the check did not finish within ${Math.round(limit / 1000)} s`
			: (r.stderr || r.stdout || `exit ${r.status}`).trim();
	return `[pr-pipeline] PR #${pr.number} stays a draft: the review ledger could not be checked (${why}). Run \`node scripts/pr-ledger.mjs ready ${pr.number}\` to see why, fix it, and try again, or ask the developer.`;
}

const firstLine = (err) =>
	String(err.stderr || err.message || err)
		.trim()
		.split("\n")[0];

/**
 * Take or release a PR's lock. The owner is the worktree the command runs in (each pipeline agent
 * has its own), so a second agent of the same stage, in another worktree, is refused too, and
 * cannot release the first one's lock.
 */
function lockCommand(action, pr, stage, cwd, now = Date.now()) {
	const file = join(stateDir(cwd), `${pr}.lock`);
	const owner =
		tryRun("git", ["rev-parse", "--show-toplevel"], cwd)?.trim() || cwd;
	const read = () => {
		try {
			return readFileSync(file, "utf8");
		} catch {
			return null;
		}
	};
	const isMine = (live) =>
		live && live.stage === stage && (live.owner ?? owner) === owner;
	if (action === "unlock") {
		const live = lockLive(read() ?? "", now);
		if (isMine(live)) rmSync(file, { force: true });
		return {
			code: 0,
			out:
				live && !isMine(live)
					? `#${pr} is held by stage ${live.stage} in ${live.owner ?? "another session"}; left it`
					: `unlocked #${pr} (${stage})`,
		};
	}
	const body = JSON.stringify({
		stage,
		owner,
		pid: process.ppid,
		at: new Date(now).toISOString(),
	});
	// Take the lock with an exclusive create, so two takers cannot both succeed. A stale lock is
	// moved aside first, and put back when another taker replaced it in the meantime.
	for (let attempt = 0; attempt < 5; attempt++) {
		try {
			writeFileSync(file, body, { flag: "wx" });
			return { code: 0, out: `locked #${pr} for ${stage}` };
		} catch (err) {
			if (err.code !== "EEXIST") throw err;
		}
		const content = read();
		if (content === null) continue; // released meanwhile
		const live = lockLive(content, now);
		if (isMine(live)) {
			writeFileSync(file, body); // the holder re-takes its own lock
			return { code: 0, out: `locked #${pr} for ${stage}` };
		}
		if (live)
			return {
				code: 1,
				out: `#${pr} is locked by stage ${live.stage}${live.owner ? ` in ${live.owner}` : ""} since ${live.at}; wait or report`,
			};
		const aside = `${file}.${process.pid}.stale`;
		try {
			renameSync(file, aside);
		} catch {
			continue; // someone else moved it
		}
		if (readFileSync(aside, "utf8") !== content)
			try {
				linkSync(aside, file); // it was a fresh lock: put it back unless a new one exists
			} catch {}
		rmSync(aside, { force: true });
	}
	return { code: 1, out: `#${pr}: could not take the lock; try again` };
}

// ---------------------------------------------------------------------------------------------
// Entry point

/** The commands a person or an agent runs, as opposed to the hook events Claude Code sends. */
export const CLI_COMMANDS = [
	"arm",
	"lock",
	"unlock",
	"declined",
	"finalizing",
	"publish-local-ci",
];

async function main([event, ...rest]) {
	if (CLI_COMMANDS.includes(event)) {
		const cwd = process.cwd();
		if (event === "publish-local-ci") {
			// Post local-ci for a pushed commit whose tree has a stamp (default HEAD), e.g. after a
			// local run on a head an agent already pushed.
			const rev = rest[0] ?? "HEAD";
			const results = postLocalCiStatus(
				{ cwd, tool_input: { command: `git push origin ${rev}:refs/heads/x` } },
				Date.now() + 60_000, // a command, not a hook: no hook timeout to stay under
			);
			const r = results[0];
			if (!r) {
				console.error(
					`publish-local-ci: nothing posted: ${rev} is not a commit, or this checkout has no scripts/ci-local.mjs`,
				);
				return 1;
			}
			// The status is informational; on a commit that is not the PR's head it shows nowhere useful.
			const pr = prView(null, cwd, 15_000);
			if (pr && pr.headRefOid !== r.sha)
				console.error(
					`publish-local-ci: warning: ${short(r.sha)} is not the head of PR #${pr.number} (${short(pr.headRefOid)}); push it, or bring this checkout to the head, and publish again`,
				);
			if (!r.stamp) {
				console.error(
					`publish-local-ci: ${short(r.sha)} has no local CI stamp (run \`node scripts/ci-local.mjs\` on a clean tree first); nothing posted`,
				);
				return 1;
			}
			for (const c of r.posted) console.log(`posted ${c} on ${short(r.sha)}`);
			for (const f of r.failed)
				console.error(
					`publish-local-ci: could not post ${f.context} on ${short(r.sha)}: ${f.error}`,
				);
			return r.failed.length || !r.posted.length ? 1 : 0;
		}
		if (event === "finalizing") {
			const file = join(stateDir(cwd), `${Number(rest[0])}.finalizing`);
			if (rest[1] === "off") rmSync(file, { force: true });
			else writeFileSync(file, `${new Date().toISOString()}\n`);
			console.log(
				`finalizing #${rest[0]}: ${rest[1] === "off" ? "off" : "on"}`,
			);
			return 0;
		}
		if (event === "arm") {
			console.log(`armed ${rest[0]} wait for PR #${rest[1]}`);
			return 0;
		}
		if (event === "declined") {
			const pr = prView(rest[0], cwd);
			if (pr)
				writeFileSync(
					join(stateDir(cwd), `${pr.number}.suggested`),
					`${pr.headRefOid}\n`,
				);
			console.log(
				`will not suggest finalizing #${rest[0]} again until a new commit`,
			);
			return 0;
		}
		const r = lockCommand(event, Number(rest[0]), rest[1], cwd);
		console.log(r.out);
		return r.code;
	}

	return hook(event, JSON.parse(readFileSync(0, "utf8")));
}

/**
 * Handle one hook event (pre-bash, post-bash, post-bash-failure, wait) for the hook input. The
 * entry files (pr-pipeline-entry.sh, then pr-pipeline-entry.mjs) call it after reading stdin; `main` calls it when this file
 * runs as the hook itself.
 */
export async function hook(event, input) {
	if (process.env.GIANO_PR_PIPELINE === "off" || input.tool_name !== "Bash")
		return 0;
	if (event === "pre-bash") {
		const r = onPreBash(input);
		if (r?.deny)
			process.stdout.write(
				JSON.stringify({
					hookSpecificOutput: {
						hookEventName: "PreToolUse",
						permissionDecision: "deny",
						permissionDecisionReason: r.deny,
					},
				}),
			);
		return 0;
	}
	if (event === "post-bash")
		try {
			postLocalCiStatus(input); // for agents' pushes too
		} catch {} // a status only: fail silent
	if (input.agent_id) return 0; // D1: waits and reminders only from the main session.
	if (event === "post-bash-failure") {
		let r = null;
		try {
			r = onPostBashFailure(input);
		} catch {} // a hint only: fail silent
		if (r)
			process.stdout.write(
				JSON.stringify({
					hookSpecificOutput: {
						hookEventName: "PostToolUseFailure",
						additionalContext: r.context,
					},
				}),
			);
		return 0;
	}
	if (event === "post-bash") {
		const r = onPostBash(input);
		if (r)
			process.stdout.write(
				JSON.stringify({
					hookSpecificOutput: {
						hookEventName: "PostToolUse",
						additionalContext: r.context,
					},
				}),
			);
		return 0;
	}
	if (event === "wait") {
		const r = await onWait(input);
		if (r.code === 2)
			await new Promise((w) => process.stderr.write(r.message, w));
		// Waits that are still running (re-armed by the message) must not keep the process alive.
		process.exit(r.code);
	}
	return 0;
}

if (
	process.argv[1] &&
	resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
	const event = process.argv[2];
	main(process.argv.slice(2)).then(
		(code) => {
			process.exitCode = code;
		},
		(err) => {
			// A broken hook must never block work: report and stay silent. (The ready gate catches
			// its own errors and denies.) A command (`lock`, `arm`, ...) fails instead: its caller
			// reads the exit code, and `lock` exiting 0 would mean "you hold the lock".
			const command = CLI_COMMANDS.includes(event);
			process.stderr.write(
				`[pr-pipeline] ${command ? `${event} failed` : "hook error"}: ${err.message}\n`,
			);
			process.exitCode = command ? 2 : 0;
		},
	);
}
