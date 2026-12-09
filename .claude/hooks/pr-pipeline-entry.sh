#!/bin/sh
# The hooks' entry point (.claude/settings.json). Every Bash call starts a hook, and starting Node
# costs about 170 ms, almost all of a hook's time. This filter starts in a few milliseconds and
# hands the input to pr-pipeline-entry.mjs only when the command may concern the pipeline, with
# the same test as mayConcern() there. A false positive costs only the time saved; anything this
# filter cannot read goes to Node.

input=$(cat)

# The Bash command, still JSON-escaped. Inside a JSON string every quote is escaped, so the only
# unescaped `"command":"` is tool_input's key, never text in the command's output.
cmd=$(printf '%s\n' "$input" | sed -nE 's/.*"command"[[:space:]]*:[[:space:]]*"(([^"\\]|\\.)*)".*/\1/p')

if [ -n "$cmd" ]; then
	# Read it as the shell joins words: drop backslash-newline, turn the other escaped
	# whitespace into a space, then drop quotes and backslashes (`g""h`, `'gi't`).
	words=$(printf '%s\n' "$cmd" | sed -E 's/\\\\\\n//g; s/\\[nrt]/ /g; s/["'\''\\]//g')
	if ! printf '%s\n' "$words" |
		grep -Eiq 'gh|git|ready|pr-pipeline|markPullRequest|(^|[^[:alnum:]_])(ba|z|da)?sh([^[:alnum:]_]|$)'; then
		exit 0
	fi
fi

printf '%s' "$input" | node "$(dirname "$0")/pr-pipeline-entry.mjs" "$1"
