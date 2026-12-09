// The hooks' Node entry point. pr-pipeline-entry.sh, which .claude/settings.json runs, hands it
// the hook input only for a command that may concern the pipeline, with the same test as
// mayConcern() below, so that a plain `ls` or `grep` starts no Node at all. This file checks again
// and loads pr-pipeline.mjs only when needed. No imports here: they are what costs.

/**
 * Whether a command line may hold something the pipeline acts on: a push (`git`), `gh pr ready`,
 * `gh pr create` or a Copilot request (`gh`), the GraphQL way out of draft (`markPullRequest…`), an
 * `arm` line (`pr-pipeline`), or a shell that may run a script holding any of these. Quotes and
 * backslashes are removed first, as the shell would join the word (`g""h`, `'gi't`, `g\
 * it`), so nothing that pr-pipeline.mjs's classify() reports is skipped. A false positive costs
 * only the time this file saves.
 */
export function mayConcern(command) {
	const joined = String(command ?? "")
		.replace(/\\\n/g, "")
		.replace(/["'\\]/g, "");
	// A shell running a script (`bash x.sh`) may mark a PR ready from the script: the gate reads it.
	return /gh|git|ready|pr-pipeline|markPullRequest|\b(?:ba|z|da)?sh\b/i.test(
		joined,
	);
}

async function run(event) {
	let text = "";
	process.stdin.setEncoding("utf8");
	for await (const chunk of process.stdin) text += chunk;
	const input = JSON.parse(text);
	if (input.tool_name !== "Bash" || !mayConcern(input.tool_input?.command))
		return 0;
	const { hook } = await import("./pr-pipeline.mjs");
	return hook(event, input);
}

if (process.argv[1] === import.meta.filename)
	run(process.argv[2]).then(
		(code) => {
			process.exitCode = code;
		},
		(err) => {
			// As in pr-pipeline.mjs: a broken hook must never block work.
			process.stderr.write(`[pr-pipeline] hook error: ${err.message}\n`);
			process.exitCode = 0;
		},
	);
