# Design

## Context

See `proposal.md` for the motivation. The current state that shapes the design:

- **Repository.** Public. CI (`ci.yml`) runs on `pull_request`, so every push to a PR branch starts a run. There is
  no project `.claude/settings.json`, no hook, no project subagent and no review automation. `main` has no ruleset.
- **Copilot.** Reviews are requested by hand. The review comes from `copilot-pull-request-reviewer[bot]` with a body
  that starts with `<!-- ccr-overview-v2 -->` and a verdict line (for example `🟡 Changes recommended`, `🔵 Needs a
  closer look`). Inline comments come from `Copilot`. On #366 a review took 5 to 8 minutes after the request.
  `gh pr edit --add-reviewer @copilot` requests one (gh 2.105).
- **Copilot on drafts.** A Copilot review can be requested on a draft PR. On #366 it was requested at 10:11 while the
  PR was a draft (converted at 09:28), and the review arrived.
- **Waiting.** `gh event listen --resource <pr-url> --event com.github.pull_request.review.submitted.v1` works for our
  accounts (preview). It blocks until the event, and exits 8 on `--timeout`. `gh pr checks --watch` blocks until CI
  ends.
- **Claude Code (2.1.333), verified by the task 1 spike on 2026-12-01.**
  - A `PostToolUse` hook (matcher `Bash`) gets `tool_input.command` and `tool_response` (`stdout`, `stderr`), but no
    exit code. A command that fails fires `PostToolUseFailure` instead, so a rejected `git push` never starts a
    wait. `additionalContext` reaches the model in the same turn.
  - An `asyncRewake` hook that exits 2 a minute after the session went idle wakes it, and the model acts on the stderr
    text. In `-p` mode the run stays open until the async hook ends. `timeout: 7200` is accepted.
  - Hooks also fire for a subagent's tool calls. Their input then carries `agent_id` and `agent_type`, and both the
    injected context and the rewake go to that subagent, not to the main session. This drives D1's `arm` command.
  - The model can call the Skill tool with `skill: "code-review"` and args. The skill runs as a forked execution and
    returns its findings as text.
  - Trusting the folder shows a warning that `.claude/settings.json` configures hooks. Each developer accepts it once.
- **Documented, not re-verified.**
  - A `PostToolUse` command hook receives `tool_input.command` and can return
    `hookSpecificOutput.additionalContext` to the model.
  - A command hook with `"asyncRewake": true` runs in the background. When it exits with code 2, it wakes the session,
    even an idle one, and passes its stderr to the model. Its `timeout` is enforced.
  - A hook cannot start a subagent itself. Only the model can, through the Agent tool.
  - A subagent in `.claude/agents/*.md` may set `model`, `effort`, `isolation: worktree`, `background: true`, `tools`
    and `skills`. It can call skills, including `/code-review`, through the Skill tool.
  - `/code-review high <PR#>` reviews a PR by number. The model can start it.
- **Known flakes.** The e2e watcher-stall and AA24 DER flakes pass on a fresh runner. Re-running is the right first
  response to them, not a code change.

## Goals / Non-Goals

**Goals:**
- No developer action between "this is done" and "ready for review", apart from decisions only they can make.
- A PR is marked ready only after both reviews: the internal and Copilot reviews are part of development, not of
  external review.
- Waiting costs no tokens. Scripts wait, and agents start only when there is work.
- An agent never disturbs the developer's checkout and never rewrites history.
- Any session, any teammate and any agent can tell from the PR alone which reviews ran, on which commit, and with what
  outcome.

**Non-Goals:**
- Pushes made outside Claude Code. The developer can start a stage by hand with `/pr-pipeline`.
- A server-side pipeline (GitHub Actions with Claude). It would put an AI credential and write tokens on a public
  repository that takes outside PR content. Rejected in favour of a local pipeline.
- Merging, requesting human reviewers, or approving a PR.

## Decisions

### D1. Scripts wait, agents work

Every wait is a deterministic Node script run by an `asyncRewake` hook. It exits 0, and stays silent, when there is
nothing to do. It exits 2, with a short summary on stderr, when the model must act. The woken main session then starts
the right background subagent. The alternative was an agent that waits with `gh pr checks --watch` or Monitor. It holds
a context open for up to an hour, and Monitor stops after 30 minutes.

| Trigger | Hook | Wakes the session when | Session then starts |
|---|---|---|---|
| `git push` to a branch with an open PR (PostToolUse) | `ci-wait` (async rewake, timeout 3600 s) | CI for the pushed SHA failed | `pr-ci-fixer` |
| Developer finalizes: says it is done, or `/pr-pipeline finalize` | none, the skill | (not a hook) | the `/code-review` skill with args `high <PR#>`, then `pr-review-fixer` (stage `internal`) |
| `gh pr edit --add-reviewer @copilot` (PostToolUse) | `copilot-wait` (async rewake, timeout 3600 s) | Copilot's review on the head SHA arrived, or timed out | `pr-review-fixer` (stage `copilot`) |
| `gh pr ready` (PreToolUse) | `ready-gate` (sync) | denies unless both reviews cover the head (D9) | nothing |
| `gh pr create` without `--draft` (PostToolUse) | `on-create` (sync) | always | nothing. It says PRs open as drafts, and suggests `/pr-pipeline finalize` when the work is done |
| A failed Bash call that pushed or requested Copilot (PostToolUseFailure) | `post-bash-failure` (sync, 20 s budget) | never: it adds context when the push landed (`git ls-remote`) or Copilot may have been requested | nothing. The model runs the `arm` line it names |

Waits only start from the main session. The hook script ignores any input that carries `agent_id`, because a
subagent's rewake would go to that subagent, which has usually finished. When a subagent pushes or requests Copilot,
its report ends with the line to run, `node .claude/hooks/pr-pipeline.mjs arm <ci|copilot> <PR#>`. The main session
runs it, and the `post-bash` hook treats `arm` exactly like the `git push` or `gh pr edit --add-reviewer @copilot`
that it stands for.

A failed Bash call fires `PostToolUseFailure`, not `PostToolUse`, so `git push && npm test` with failing tests starts
no wait although the push landed. The `post-bash-failure` hook covers that without waiting itself: it checks with
`git ls-remote` whether the pushed commit is on the remote, and returns context asking the model to run the `arm`
line. It was added after the pilot on #379, which did not verify `asyncRewake` on that event, so it stays
synchronous.

`ci-wait` ignores a SHA that is no longer the branch head, so a newer push replaces it. If CI is green, it normally
exits 0 and says nothing. There is one exception, the finalize nudge in D11. The hooks check, inside the script, that the command really is one of the commands in the table, the PR
exists, it is not labelled `ai-pipeline:off`, and `GIANO_PR_PIPELINE` is not `off`. They use matcher `Bash` and no
`if`, so the matching is unit-tested in one place.

### D2. One hook script, one skill, two subagents

- `.claude/hooks/pr-pipeline.mjs <event>` holds the dependency-free hook logic: parsing commands, looking up the PR,
  the waits and the lock. Tests use `node --test`, as `scripts/check-*.mjs` do.
- `scripts/pr-ledger.mjs` reads and writes the ledger (D4). It is a separate script because humans and CI may use it.
- `.claude/skills/pr-pipeline/SKILL.md` is the procedure of each stage, the fix-or-ask rule (D5), and the manual entry
  point (`/pr-pipeline [finalize|status|ci|review|copilot] [PR#]`). Both subagents preload it, so the rules live in one place.
- `.claude/agents/pr-ci-fixer.md` uses `model: inherit`, `effort: medium`, `isolation: worktree` and
  `background: true`. A CI fix is usually mechanical.
- **The internal review is the built-in `/code-review` skill at level `high`, and nothing else.** The session invokes
  it with the Skill tool, `skill: "code-review"`, `args: "high <PR#>"`, exactly as a developer would type
  `/code-review high <PR#>`. In a terminal session the skill runs as its own background fork, so it does not block the
  session. The pipeline does not wrap it in a custom review prompt, change its level, or pass `--comment`. It does not
  pass `--fix` either, because `--fix` edits the developer's working tree (D3).
- `.claude/agents/pr-review-fixer.md` uses `model: inherit`, `effort: high`, `isolation: worktree` and
  `background: true`. It reviews nothing itself. In stage `internal`, it receives the skill's findings verbatim and
  applies D5 to them. In stage `copilot`, it reads
  Copilot's threads. Both stages then apply D5.

### D3. Agents work in a detached worktree and push by refspec

The developer's checkout has the PR branch checked out, and git does not allow the same branch in two worktrees.
Agents therefore run `git checkout --detach origin/<branch>` in their worktree. They commit there, and push with
`git push origin HEAD:refs/heads/<branch>`, never with `--force`. When the push is rejected because the branch moved,
the agent rebases onto `origin/<branch>` and retries once. If it is rejected again, the agent reports and stops. The
agent runs `pnpm install --frozen-lockfile`, and initialises submodules only when the failure is in
`packages/contracts`.

To keep the developer's next push working, a `PreToolUse` hook on `git push` in the main checkout fetches the branch.
When `origin/<branch>` has commits that are not local, the hook denies the push and gives the reason: the pipeline
pushed N commits (it lists them), so run `git pull --rebase` first. This never force-pushes. The denial makes the model
rebase and push again.

### D4. The ledger is one sticky PR comment, mirrored by labels

GitHub is the only state that every session and teammate shares, so the ledger lives on the PR. It is one comment
that starts with `<!-- giano-pr-ledger v1 -->`, written by a repo owner, member or collaborator (anyone can comment
on a public repo, so a marker comment by anyone else is ignored). It holds a human-readable table and a fenced JSON
block, and `scripts/pr-ledger.mjs` rewrites it in place. Two writers at once (a teammate, the main session and an
agent) must not lose an entry: `record` writes only when the comment's `updated_at` is unchanged since it read it,
reads the write back, and retries otherwise. GitHub has no conditional update for comments, so a gap of a few
milliseconds between that check and the write remains (see Risks):

```json
{
  "entries": [
    { "stage": "internal", "effort": "high", "sha": "abc1234…", "at": "2026-12-01T10:00:00Z",
      "outcome": "clean|fixed|decisions-pending", "fixed": 4, "deferred": 1,
      "fixCommits": ["def5678…"], "notes": "1 deferred: changes the relay API (asked the developer)" },
    { "stage": "copilot", "sha": "def5678…", "reviewId": 6086884658, "outcome": "fixed", "fixed": 2, "replied": 3 },
    { "stage": "ci", "sha": "0a1b2c3…", "outcome": "fixed", "fixCommits": ["0a1b2c3…"] }
  ]
}
```

The `ci` stage is not a review. The CI fixer records one after each push, only so that its commits join the
`fixCommits` that coverage leaves out (added after the pilot on #379). It gets no label, and coverage, readiness and
the Copilot rounds ignore it.

Labels `ai-review:high` and `ai-review:copilot` mirror the last entry of each stage, so the PR list can be filtered by
them. The ledger is authoritative. Sub-commands: `show`, `record`, `covers <stage> [--effort high]`.

`covers` answers the question every agent asks before a review. It exits 0 when a matching entry exists and the
change since its `sha` is small. It exits 1, with the reason, when no entry exists or the change is substantial. The
change is measured by `git diff --shortstat <sha>..<head>`, without the files changed only by commits in `fixCommits`.
"Substantial" means more than 300 changed lines, or any change under `packages/contracts/src`. Both numbers are in the
script and documented in the skill. When `covers` exits 0, the agent tells the user that a high review already ran on
`<sha>` and does not run it again, unless the user asks it to.

The alternatives were rejected. A file committed to the branch adds noise to every diff and conflicts in stacks. A
local file is invisible to teammates and other machines. A check run needs a GitHub App or Actions.

### D5. Fix or ask

An agent fixes, commits and pushes without asking when the fix is clear and stays inside the PR's intent:

- lint or format failures, type errors, and a missing changeset (an empty changeset for test-only `packages/` changes);
- a test that the PR broke, when the code is wrong and not the test's expectation;
- a review finding that is a clear bug, a missing guard, or a missing test, and that the agent agrees with.

It stops and asks, through its final report, about:

- a change to behaviour, public API, the wire format, or the database schema that the PR did not already intend;
- anything under `packages/contracts/src` (bytecode and CREATE2 addresses);
- a dependency, lockfile, CI-workflow or security-register change (ABIP-6 and ABIP-7, accepted findings);
- a finding that conflicts with an OpenSpec spec or an earlier decision, or that the agent disagrees with;
- a CI failure it cannot reproduce or explain, after one re-run of the failed jobs. It may run
  `gh run rerun --failed` once per SHA without asking, for the known flakes.

For a Copilot thread, the agent always replies. For a fix, it names the commit. For a disagreement, it gives its
reasoning. For a decision, it says that the developer was asked. It resolves the threads it fixed or answered
conclusively, and leaves decision threads open. Commits use Conventional Commits (`fix: …`, `test: …`) and carry no AI
attribution, as for every other commit.

### D6. Reporting back

Each subagent ends with a short report: what it fixed (with commits), what it re-ran, the decisions it needs (each with
options and a recommendation), and the ledger entry it wrote. The main session passes the report on. When the report
has decisions, the session asks the developer, then sends the answers to the same agent with SendMessage, so the agent
keeps its context. A decision also triggers `PushNotification`, because the developer may be away. When nothing is
relevant to report (CI green, review clean), the pipeline stays quiet, apart from one line when a stage completes.

### D7. One pipeline per PR

A lock file at `$(git rev-parse --git-common-dir)/pr-pipeline/<PR#>.lock` holds the stage, the owner (the worktree
that took it, since each agent has its own), the PID, and a start time. All worktrees of the clone share it. A stage
that finds a live lock (younger than 90 minutes) held by another stage, or by another worktree of the same stage, on
the same PR does not start, and the hook tells the model what is running. Only the owner can release it. `pr-ci-fixer` and the
`internal`/`copilot` stages take the lock only while they change the branch, not while they wait.

### D8. Stage order and re-runs

The whole sequence runs on the draft:

1. Development: on each push, `ci-wait`, then `pr-ci-fixer` on failure.
2. Finalize (the developer says the work is done, or runs `/pr-pipeline finalize`): `/code-review high <PR#>`, then
   `pr-review-fixer internal` on its findings, unless `covers internal --effort high` says it is already covered. Its
   fixes go through the CI loop like any other push.
3. When every internal finding is addressed (fixed, or decided by the developer and applied), the pipeline archives
   the OpenSpec change if this PR completes it (D10), then requests Copilot on the draft without asking. It does so only when `covers copilot` says no Copilot review covers the head.
4. `copilot-wait`, then `pr-review-fixer copilot`. Then the Copilot rounds of D12: `pr-ledger copilot-next` says
   whether to request another review (back to step 3's request), wait for decisions, stop, or report to the developer.
5. Mark ready (D9).

A PR turned back into a draft and finalized again runs step 2 only when `covers` says the change since the last
review is substantial, and step 3 only when it says the same for Copilot.

### D9. Marking ready is the pipeline's last step, and it is gated

After step 4, the pipeline runs `gh pr ready` itself when all of these hold on the head commit:
`covers internal --effort high` and `covers copilot` both exit 0, no decision is pending in the ledger, and
`gh pr checks` is green. It reports this in one line with the two ledger entries. If any condition fails, the PR stays
a draft and the report says what is missing. Marking a PR ready notifies reviewers, so it happens only when those
checks hold, never as a fallback.

The session learns that CI went green after the Copilot fixes through a marker:
`node .claude/hooks/pr-pipeline.mjs finalizing <PR#> on` at the start of finalize, `off` after marking ready. While the
marker exists, `ci-wait` also wakes the session on green CI.

The `ready-gate` PreToolUse hook applies the same `covers` checks to any `gh pr ready` that Claude runs, including the
pipeline's own, and denies it with the missing items. CI is not part of the gate, because a human may want a red PR
seen, and the pipeline checks CI before it marks ready anyway. The opt-out lifts the gate. Marking ready from the
GitHub UI or a plain terminal is not gated; that is the developer's explicit choice. Unlike the push guard and the
waits, which fail open, the gate fails closed: when the check errors or does not finish in time, it denies with the
reason.

### D10. The PR that completes an OpenSpec change archives it, before Copilot

Until now, every archive was a separate follow-up PR (#293, #300, #345, #346, #363, #364). That costs a CI run and a
review round, and leaves `main` with new code and old specs in between. Archiving in the PR shows reviewers the main
specs as they will be after the merge, so they can check that the code and the spec agree.

- **When.** After the internal review is addressed, and before Copilot. The internal review can still change behavior,
  so archiving after it avoids editing an archived spec. Copilot comes after, so it also reviews the archive commit and
  the spec sync.
- **Which change.** The pipeline finds the changes under `openspec/changes/` (not `archive/`) that the PR's diff
  touches. It archives a change only when the PR checks off its last task and no PR stacked on this one touches the
  same change (`gh stack` or open PRs whose base is this branch).
- **How.** The `openspec-archive-change` skill, with "Sync now". The pipeline commits the result as
  `chore(openspec): archive <change>`, in the reviewer's worktree, and pushes it as in D3.
- **Open tasks.** The archive skill asks before archiving with incomplete tasks. The pipeline turns that question into
  a decision for the developer (D6): archive now and list the open tasks as follow-ups in the PR description, or keep a
  separate archive PR. Tasks that can only run after merge (a pilot, a first run on `main`) are the usual case.
- **Ledger.** The archive is recorded as an `archive` entry with the change name and commit, so `covers` counts it among
  the pipeline's own commits.

### D11. The AI suggests finalizing; the developer decides

Finalize starts the expensive, outward-facing part of the pipeline, so only the developer starts it. A developer may
not notice that a PR is finished, so the AI points it out. There are two triggers:

- **Judgment (skill and `AGENTS.md`).** When Claude has implemented and pushed what the developer asked for on a draft
  PR, and lint and tests pass locally, it ends its message with a one-line suggestion: the PR looks done, run
  `/pr-pipeline finalize`. It never runs finalize without the developer's confirmation. A plain "yes" counts as
  confirmation.
- **Deterministic nudge (`ci-wait`).** When CI turns green on a draft whose ledger has no internal entry, and every
  OpenSpec change that the PR's diff touches has all its tasks checked, `ci-wait` exits 2 with the note "PR #N looks
  ready to finalize". This catches the case where the session did not notice, for example after a CI fix. A PR that
  touches no OpenSpec change gets no nudge, because the script cannot tell whether it is done.

Both triggers suggest at most once per head commit. The marker
`$(git rev-parse --git-common-dir)/pr-pipeline/<PR#>.suggested` holds the SHA. When the developer declines, the AI
writes the current head there, and it suggests again only after a new commit.

### D12. Copilot runs in up to three rounds, and repeats of rejected findings do not count

Added after the pilot on #379 (2026-12-02). One Copilot review is often not enough. Its second look at the fixed code
finds what the first fixes broke, or what the first review missed. The pipeline therefore asks Copilot again after
each round whose comments it addressed:

- **Rounds.** A round is one Copilot review in the current finalize, counted by review ID (`copilotRounds`). Finalize
  records a `finalize` entry (outcome `started`) when it begins, and rounds count from the latest one, or from the
  start of the ledger when there is none. A second internal review in the same finalize does not reset the count: the
  developer asked for at most 3 Copilot reviews (decided on #379, 2026-12-02). Copilot still reviews again after it,
  if a round is left. The limit is `MAX_COPILOT_ROUNDS` = 3, which bounds cost and time (about 10 minutes and one
  premium request per round). The fixer records each round's entry, and `record` stores the round number.
- **The next step is computed, not judged.** `node scripts/pr-ledger.mjs copilot-next <PR>` prints one of:
  - `request N`: no round yet, or the last round had comments and rounds are left, or a clean review is out of date
    (D4's substantial-change rule);
  - `wait`: the last round has decisions pending;
  - `done`: the last round was clean and still covers the head, or the developer accepted;
  - `exhausted`: three rounds ran and the last still had comments.

  The ready gate (D9) requires `done`.
- **After three rounds.** The fixer still addresses the third round's comments, so the PR does not keep known
  problems. Nothing requests a fourth review. The session reports the remaining comments to the developer and leaves
  the PR a draft. When the developer accepts, the session records
  `record <PR> --stage copilot --sha <head> --outcome accepted`, and finalize goes on to mark ready.
- **Repeated false positives.** GitHub documents that Copilot "may repeat previous comments, even if you resolved or
  downvoted them". If every repeat counted as a comment, one false positive would use up all three rounds. So when a
  comment repeats a finding that the pipeline rejected in an earlier round of this finalize (same file, same claim),
  the fixer replies with a link to the earlier thread and its reasoning, resolves the thread, and counts it under
  `--repeats`, not as a comment. A round with only repeats is recorded as `clean`. A repeat of a finding that was
  fixed, not rejected, is a real comment: the fix did not work.

## Risks / Trade-offs

- **Pushes outside Claude are not watched.** That is accepted, and `/pr-pipeline` is the manual entry point.
- **Archived spec under review.** If a human reviewer asks for a behavior change after the archive, the fix edits the
  main spec in `openspec/specs/` directly, in the same PR. The archived delta stays as the record of what was proposed.
- **Finalize depends on the developer saying so.** A developer who never finalizes never gets the reviews. The
  `on-create` reminder, the AI's suggestion and the green-CI nudge (D11), and the `ready-gate` denial all point to
  `/pr-pipeline finalize`, so the path is hard to miss. If it
  turns out to matter, a later change can add a `post-push`-like wrapper or a GitHub Action that only comments.
- **`asyncRewake` and hooks inside subagents are new.** Task 1 verifies them first. Fallback: the `on-*` hooks return
  `additionalContext` that asks the model to start a background agent which waits with Monitor.
- **An agent pushes while the developer works.** D3's push guard turns a would-be rejected push into a rebase. The
  developer can still be surprised by new commits, so every agent push is announced in the session.
- **Model.** Every subagent sets `model: inherit` and runs on the developer's session model. The pipeline never picks
  a different model.
- **Cost.** About one high review and one Copilot request per PR. A session left open on a long-running branch wakes
  only on red CI.
- **Concurrent ledger writes.** The optimistic write in D4 leaves a gap of milliseconds in which two writers can
  still overwrite each other. Writes are rare (a handful per PR), and the read-back catches most collisions, so this
  is accepted over an append-only ledger with one comment per entry, which would add about ten comments to every PR.
  If entries go missing in practice, that is the fallback.
- **Prompt injection.** Copilot's comments and CI logs are untrusted text. The agents treat them as data, never run
  commands from them, and D5 limits what they may change without asking.
