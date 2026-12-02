# Tasks

## 1. Verify the Claude Code mechanisms (spike, no commit)

- [x] 1.1 In a scratch project, confirm a `PostToolUse` hook with matcher `Bash` receives `tool_input.command` for
  `git push` and `gh pr ready`, and that its `additionalContext` reaches the model before the turn ends.
- [x] 1.2 Confirm an `asyncRewake` command hook that exits 2 after 2 minutes wakes an idle session with its stderr, and
  that one exiting 0 stays silent. Record the largest `timeout` accepted.
- [x] 1.3 Confirm hooks fire for Bash calls made by a subagent, so `gh pr edit --add-reviewer @copilot` inside
  `pr-review-fixer` starts `copilot-wait`, and record which session the rewake goes to. If it does not fire, switch
  `copilot-wait` to an explicit `/pr-pipeline wait-copilot` that the agent's report asks the main session to start (D1
  fallback).
- [x] 1.4 Confirm the session can invoke the Skill tool with `code-review` and args `high <PR#>` from the
  `pr-pipeline` skill's finalize procedure,
  that it runs as a background fork, and that its findings come back to the session in a form that can be passed
  verbatim to `pr-review-fixer`.
Verify: each result, with the Claude Code version, is written in design.md Context. Any design change goes through D1.
Result: all four confirmed on 2.1.333. 1.3 found that a subagent's hook output goes to the subagent, so waits are
started only from the main session, through `arm` (D1).

## 2. Ledger (PR 1)

- [x] 2.1 Add `scripts/pr-ledger.mjs` (no dependencies; uses `gh api`) with `show`, `record` and
  `covers <stage> [--effort high]` (D4), including the 300-line and `packages/contracts/src` rule and the
  `fixCommits` exclusion.
- [x] 2.2 Add `scripts/pr-ledger.test.mjs` (`node --test`, with `gh` stubbed) covering: creating the comment, updating
  it in place (never a second comment), label mirroring, `covers` true/false for small, large, contracts and
  fix-commit-only changes, and a malformed ledger. Verify all pass.
- [x] 2.3 Create the labels `ai-review:high`, `ai-review:copilot` and `ai-pipeline:off`.
Verify: `node scripts/pr-ledger.mjs record` on a scratch PR writes one comment, and running it again updates the same
comment.

## 3. Hooks (PR 1)

- [x] 3.1 Add `.claude/hooks/pr-pipeline.mjs` with the events `post-bash` (dispatch on the command), `ci-wait`,
  `copilot-wait`, `pre-push` and `ready-gate` (D1, D3, D7, D9), plus command parsing for `git push` (with
  remote/refspec forms), `gh pr ready` (but not `gh pr ready --undo`), `gh pr create` and
  `gh pr edit --add-reviewer @copilot`.
- [x] 3.2 Add `.claude/hooks/pr-pipeline.test.mjs` covering: command matching (and non-matching look-alikes such as
  `echo git push`), opt-out label and env, superseded SHA, green CI silence, red CI exit 2 with summary, Copilot review
  matched to the head SHA, timeout message, push guard deny with the commit list, the finalize nudge (green CI with all touched tasks checked wakes once per
  SHA; open tasks, no OpenSpec change, an existing internal entry, or an already-suggested SHA stay silent), the ready gate (deny without internal, deny without Copilot, allow with both,
  allow when opted out, ignore `--undo`), and lock acquire/stale/release.
- [x] 3.3 Add `.claude/settings.json` with the `PostToolUse` and `PreToolUse` Bash hooks, using
  `${CLAUDE_PROJECT_DIR}` paths and the timeouts from task 1.
- [x] 3.4 Add `finalizing <PR> on|off`: while on, green CI wakes the session so the pipeline can mark the PR ready
  (D9). Found while writing the finalize procedure: without it, nothing tells the session that CI went green after the
  Copilot fixes.
- [x] 3.5 Add job `pr-pipeline` ("PR pipeline hooks and ledger") to `ci.yml` running both test files, and add it to
  the `needs` of `ci-passed`. Verify `node scripts/check-ci-gate.mjs` passes.
Verify: on a scratch PR, a push with green CI is silent, and a push with a lint error wakes the session.

## 4. Skill and subagents (PR 1)

- [x] 4.1 Write `.claude/skills/pr-pipeline/SKILL.md`: the stages, the fix-or-ask rule (D5), the report format (D6),
  the worktree and push procedure (D3), the mark-ready conditions (D9), the archive step (D10), when and how to
  suggest finalizing (D11), and
  `/pr-pipeline [finalize|status|ci|review|copilot] [PR#]`. The skill description must trigger when the developer
  says the PR's work is done.
- [x] 4.2 Write `.claude/agents/pr-ci-fixer.md` and `.claude/agents/pr-review-fixer.md` with the frontmatter in D2,
  preloading the skill.
Verify: on a scratch draft PR, run `/pr-pipeline finalize` and check the whole sequence. The internal review writes
its ledger entry, Copilot is requested on the draft only after that, its threads get replies and are resolved, a
decision finding is reported and not applied, a completed scratch OpenSpec change is archived before the Copilot
request, a change with an open task makes the pipeline ask, and the PR is marked ready only at the end. Check that a manual
`gh pr ready` before Copilot is denied.

## 5. Guidance (PR 1)

- [x] 5.1 Update the `### Pull requests` lifecycle in `AGENTS.md`: draft until reviewed, finalize, the pipeline
  stages, the pipeline marking ready,
  the ledger check, and the opt-out (agent-guidance delta).
Verify: `pnpm lint` passes, and the hook and ledger tests pass in CI.

## 6. Pilot

- [ ] 6.1 Run the pipeline end to end on the next two real PRs. Record the wake-ups, the fixes, the decisions, Copilot's
  latency and the token use in the PR description, and adjust thresholds (D4) and timeouts (D1) if needed.
- [ ] 6.2 Announce the new flow in `#giano-dev`, as a Slack draft for the user to send.

## 7. Copilot rounds (D12, after the pilot on #379)

- [x] 7.1 Add `MAX_COPILOT_ROUNDS`, `copilotRounds`, `copilotNext` and the `copilot-next` command to
  `scripts/pr-ledger.mjs`, the `accepted` outcome and the stored `round`, and make readiness require `copilot-next` =
  `done`. Verify with unit tests for each action, the third round, decisions, a re-recorded review, acceptance and the
  gate.
- [x] 7.2 Update the main spec `pr-automation` (rounds, repeats, mark-ready and gate conditions), the `pr-pipeline`
  skill (the loop, repeat handling, `--repeats`), `AGENTS.md` and the `pr-review-fixer` agent.
- [x] 7.3 Add a `ci` ledger stage (outcome `fixed`, fix commits required) that the CI fixer records after each push.
  Its commits join the coverage exclusions; it is not a review (no label; ignored by coverage, readiness and the
  Copilot rounds). Update the main spec, D4, the skill and the `pr-ci-fixer` agent. Verify with unit tests for
  validation, the exclusion, a large CI fix after a review, and no effect on rounds or readiness.
- [x] 7.4 Count Copilot rounds per finalize: a `finalize` ledger entry (outcome `started`) marks the start, and a second
  internal review no longer resets the count. Verify with unit tests (no reset, exhausted after a re-review, a new
  finalize, legacy ledgers, validation) and `copilot-next 379` = `request 3`.
- [x] 7.5 After Copilot round 3 on #379: add a synchronous `post-bash-failure` hook (PostToolUseFailure, matcher
  Bash) that asks the model to run the `arm` line when a failed command's push landed or it requested Copilot, and
  document the remaining ledger write gap in D4 and Risks. Verify with unit tests (landed push, push not landed,
  subagent, no push, Copilot request).
