# Proposal

## Why

The Giano stand-up on 2026-12-02 reviewed the PR pipeline (`pr-automation`) and raised five gaps. The developer chose to
close all five, plus one that follows from the first:

1. **CI fails on GitHub after 10 minutes or more**, for problems that a local run would catch in a few minutes. Each failed run
   costs runner time, and on #379 the Docker matrix and E2E ran on every push.
2. **Local test runs fail on their environment, not on the code.** The AI assumes a variable, a service or a tool is
   there, the run fails, and it loops on setup (Diogo).
3. **Code review widens a PR's scope.** Fixing a finding pulls in unrelated changes (Rui).
4. **There is no security review**, only the general code review and Copilot.
5. **An agent can make CI green by weakening it**: deleting or skipping a failing test, adding a suppression, or
   loosening a check (Diogo).
6. **Local checks alone do not save GitHub minutes.** GitHub still runs every workflow on every push to a draft.

## What Changes

- **Local CI before every push** (new capability `local-ci`). `node scripts/ci-local.mjs` runs the same commands as
  GitHub CI, chosen by the files the branch changes:
  - **quick tier**, before every push: lint, typecheck, unit tests, policy checks, audit, secret scan;
  - **full tier**, before the PR leaves draft: adds the service tests, contracts, E2E and image builds that the diff
    touches.

  A passing run writes a stamp for the commit's tree. Pushing is denied without a quick stamp, both through Claude
  (the pre-push hook) and from a terminal (a checked-in git `pre-push` hook). After a push, the stamp is published as a
  commit status (`local-ci/quick`, `local-ci/full`). A manifest maps each GitHub job to its local command, and a CI
  check fails when a job is neither mapped nor marked GitHub-only.
- **Environment preflight.** Each local job declares what it needs: tools, a reachable Docker, free ports, installed
  dependencies that match the lockfile, and variables. The runner checks all of it before running anything, and stops
  with a list of fixes. Jobs run with a minimal environment plus the variables they declare, so a stale variable in the
  developer's shell cannot change a result.
- **Heavy GitHub workflows skip drafts.** `docker.yml`, `e2e.yml` and `codeql.yml` no longer run on draft PRs. They
  run when a PR leaves draft, on `main`, and on a draft labelled `ci:full`. They stay the required checks for merging.
  Marking ready requires a local full-tier pass (`local-ci/full`) and green GitHub checks instead.
- **Security review in finalize.** After the internal review, finalize runs the built-in `/security-review` skill as
  is. `pr-review-fixer` applies the fix-or-ask rule to its findings in stage `security`, and the ledger records it.
  Marking ready requires it.
- **Scope guard.** An agent's fix may change only the files the PR already changed, plus their tests and a changeset.
  Anything else is a decision. A check run at the agent's push denies commits that touch other files.
- **One-way and two-way doors.** Finalize classifies the PR. A one-way PR (migrations, contracts, wire format,
  infrastructure, a major release) needs a human reviewer before it leaves draft. A two-way PR is AI-reviewed only.
- **Test-integrity guard.** Deleting, skipping or weakening a test, adding a suppression, or loosening a check is
  always a decision. A check run at the agent's push denies commits that do any of these. Developers' own pushes are
  not checked.

## Capabilities

### New Capabilities
- `local-ci`: the local CI runner, its tiers, job selection, environment preflight, stamps, push enforcement, and the
  manifest that keeps it in line with GitHub CI.

### Modified Capabilities
- `pr-automation`: a security review stage, the scope and test-integrity guards, local CI before agents' pushes, and
  the ready gate requiring the security review and a local full-tier pass.
- `ci-security-gates`: CodeQL and the image scan run on non-draft PRs, `main` and `ci:full` drafts, instead of on
  every pull request.

## Impact

- **New files:**
  - `scripts/ci-local.mjs`, `scripts/ci-local.jobs.mjs` and `scripts/check-ci-local.mjs`, with tests;
  - `.githooks/pre-push`.
- **Changed files:**
  - `.claude/hooks/pr-pipeline.mjs` and `scripts/pr-ledger.mjs`, with their tests;
  - the `pr-pipeline` skill and the two agents;
  - `AGENTS.md`;
  - `.github/workflows/docker.yml`, `e2e.yml`, `codeql.yml` and `ci.yml` (`ci.yml` gains the manifest check);
  - root `package.json`, whose `prepare` script sets `core.hooksPath`.
- **GitHub:** a `ci:full` label and an `ai-review:security` label. Commit statuses `local-ci/quick` and
  `local-ci/full` posted by developers' `gh`. No secrets, rulesets or required-check changes.
- **Cost:** Docker, E2E and CodeQL run once per PR (when it leaves draft) instead of on every push. Local runs cost
  developer machine time.
- **Out of scope:**
  - shared CI recipes across projects;
  - running Docker amd64 builds locally on Apple silicon (only the native architecture is built locally).
