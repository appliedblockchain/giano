# Proposal

## Why

Getting a pull request from first push to human review is manual today, and every step depends on someone remembering
it:

- After a push, the developer checks CI by hand, or asks Claude to, and then asks again to fix a failure.
- Whether an internal code review runs, and at what effort, is up to the developer. Nothing records that a review ran,
  so a second session or a teammate cannot tell, and reviews are either skipped or repeated.
- A Copilot review is requested by hand on some PRs (#360 to #366) and not on others (#367 to #370). When one runs,
  someone has to come back for it, read its threads, fix or answer each one, and resolve them.

The result is uneven review coverage, wasted waiting time, and fixes that land after a human reviewer has already
started.

## What Changes

A checked-in Claude Code pipeline drives every PR through the same stages. It runs locally in the developer's Claude
Code session, with their subscription and toolchain. No AI credential is added to this public repository.

- **Draft until reviewed.** PRs are opened as drafts and stay drafts through both reviews, which count as part of
  development. When the work is done, the developer finalizes the PR, either by saying so or with
  `/pr-pipeline finalize`. That starts the review stages.
- **CI watcher on every push.** When a push to a PR branch goes through Claude, a background agent waits for that
  commit's CI. When CI fails, it finds the cause. A clear defect from the diff (lint, types, a test the change broke, a
  missing changeset) gets fixed, committed and pushed without asking. Anything else (a known flake, an infrastructure
  failure, a fix that would change behavior) goes back to the developer with the evidence.
- **The AI suggests when a PR is done.** When the requested work is pushed and checks pass, Claude suggests running
  `/pr-pipeline finalize`. Green CI on a draft whose OpenSpec tasks are all checked also prompts the suggestion. The
  developer always confirms.
- **Internal review on finalize.** When the PR is finalized, the session runs the built-in `/code-review high <PR#>`
  skill, as is. A background agent then fixes the clear findings and stops to ask about decisions. Decisions cover
  behavior or API changes, contract semantics, dependency and lockfile changes, findings that conflict with a spec,
  and findings the agent disagrees with.
- **Archive before Copilot.** If the PR completes an OpenSpec change, the pipeline archives it in the same PR, with
  its specs synced, after the internal review and before Copilot. It asks first when tasks are still open (for example
  tasks that need the merge). This replaces the separate archive PRs (#363, #364 and earlier).
- **Copilot review last, on the draft.** When every internal finding is addressed, the pipeline requests a Copilot
  review without asking (`gh pr edit --add-reviewer @copilot`) and waits for it with `gh event listen`. It then handles Copilot's threads by
  the same rule: it fixes the clear ones, replies to each thread with what it did or why it did not, resolves it, and
  asks the developer about decisions.
- **Ready for review is the final step.** When both reviews cover the head commit, no decision is pending and CI is
  green, the pipeline marks the PR ready (`gh pr ready`) and says so. A guard denies any `gh pr ready` from Claude
  while either review is missing.
- **Review ledger on the PR.** One sticky PR comment records each review stage: kind, effort, the commit reviewed, the
  outcome, and the findings fixed and deferred. A label (`ai-review:high`, `ai-review:copilot`) mirrors it. Every agent
  and every session reads the ledger before starting a review. When a high review already covers the PR, the agent
  tells the user and does not run it again, unless the user asks or the code changed substantially after the reviewed
  commit.
- **One pipeline per PR.** A local lock stops two sessions or two agents from working on the same PR at once. A newer
  push replaces the CI watcher for an older commit.
- **Developer stays in charge.** Agents work in a separate git worktree, never on the developer's checkout, never
  force-push, and never merge. Before Claude pushes from the main checkout, a guard rebases onto commits that an agent
  pushed to the branch, so a push is never rejected or forced.
- **Opt-out.** A PR labelled `ai-pipeline:off`, or a session with `GIANO_PR_PIPELINE=off`, skips every stage.

## Capabilities

### New Capabilities
- `pr-automation`: the stages a PR goes through, what starts each stage, what an agent may fix on its own and what it
  must ask about, the review ledger, and how concurrent agents and the developer stay out of each other's way.

### Modified Capabilities
- `agent-guidance`: the pull-request lifecycle in `AGENTS.md` describes the draft-then-ready flow and the review
  ledger, and tells every agent to check the ledger before running a review.

## Impact

- **New files.** `.claude/settings.json` (project hooks), `.claude/hooks/pr-pipeline.mjs` and its tests,
  `.claude/agents/pr-ci-fixer.md`, `.claude/agents/pr-review-fixer.md`, `.claude/skills/pr-pipeline/` (the stage
  procedures and the ledger helper), and `scripts/pr-ledger.mjs` with tests.
- **Changed files.** `AGENTS.md` (pull-request lifecycle), `.gitignore` if the lock files need it.
- **GitHub.** Two labels created once (`ai-review:high`, `ai-review:copilot`) plus `ai-pipeline:off`. `ci.yml` gains
  one job that runs the hook and ledger unit tests. No ruleset or secret changes, and no AI credential in GitHub.
- **Cost.** One `/code-review high` run per PR, normally, and one Copilot premium request per PR, plus one per
  re-request after substantial changes.
- **Out of scope.** Pushes made outside Claude Code (from a plain terminal or an IDE) do not start the CI watcher. The
  developer can start any stage by hand with `/pr-pipeline`. A server-side (GitHub Actions) pipeline, auto-merge, and
  requesting human reviewers are also out of scope.
