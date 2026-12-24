// Shell command parsing for the PR pipeline hooks (pr-pipeline.mjs): what a Bash command line
// would run, as far as the pipeline cares: a push, `gh pr ready`, `gh pr create`, a Copilot request,
// an `arm` line. Pure apart from reading a script a shell is asked to run. No dependencies.
// pr-pipeline.mjs re-exports every export of this file.

import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, isAbsolute, join, resolve } from "node:path";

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
