# Tasks

## 1. Local CI runner (D1–D3)

- [x] 1.1 Add `scripts/ci-local.jobs.mjs`: one entry per locally runnable job of `ci.yml`, `e2e.yml`, `docker.yml` and `determinism.yml`, with the CI job's own commands, paths, tier, needs and env. Mark `githubOnly` jobs with a reason.
- [x] 1.2 Add `scripts/ci-local.mjs`: job selection, preflight (D2), minimal environment, sequential and `--jobs N` runs, logs, stamps, `verify --tier --rev --json`, `--list`, `--preflight`, `--keep-going`. Refuses to stamp a dirty tracked tree.
- [x] 1.3 Add `scripts/check-ci-local.mjs` (drift check, D1) and a `ci.yml` job for it, in `ci-passed` needs.
- [x] 1.4 Add `.githooks/pre-push` (D3) and the root `prepare` script that sets `core.hooksPath`.
- [x] 1.5 Tests (`node --test`) for selection, preflight failures (missing tool, port in use, Docker down, stale node_modules, missing variable), the minimal environment, stamping and dirty-tree refusal, `verify` by tree, the drift check, and the git hook.
Verify: `node scripts/ci-local.mjs --tier quick` passes on this branch, and its stamp is accepted by `verify`.

## 2. Pipeline hooks and ledger (D3, D5–D7)

- [x] 2.1 `pre-bash`: deny a push without a quick stamp (`verify`), with the `GIANO_LOCAL_CI=skip` escape. For subagents, also the scope guard and the test-integrity guard, with their approval variables.
- [x] 2.2 `post-bash`: post the `local-ci/<tier>` commit status for a pushed commit whose tree has a stamp.
- [x] 2.3 `scripts/pr-ledger.mjs`: a `security` stage (label `ai-review:security`) and `ready` requiring a security review and the `local-ci/full` status. The `scope` and `test-guard` checks live in `scripts/pr-guards.mjs` (CLI and module), which the hook imports.
- [x] 2.5 `publish-local-ci [rev]`: post `local-ci/<tier>` for a commit already pushed (after a full-tier run at finalize). An explicit-lease force push (`--force-with-lease=<ref>:<sha>`) from the main session passes the foreign-commit guard; agents' force pushes are denied.
- [x] 2.4 Tests for each.

## 3. Workflows (D4)

- [x] 3.1 `docker.yml`, `e2e.yml`, `codeql.yml`: trigger on `opened`, `synchronize`, `reopened` and `ready_for_review` (no `labeled`, D4), and skip drafts without `ci:full`, including the E2E summary job. Keep `main`, tags and the schedule unchanged.
- [x] 3.2 Create the `ci:full` and `ai-review:security` labels.
Verify: `node scripts/check-ci-gate.mjs` passes. A push to the draft runs `ci.yml` only, and a push after adding `ci:full` (or `gh workflow run`) starts the heavy workflows.

## 4. Skill, agents and guidance

- [x] 4.1 The `pr-pipeline` skill: the security stage (D5), local CI before every push, the scope and test-integrity rules, the ready conditions.
- [x] 4.2 `pr-ci-fixer` and `pr-review-fixer`: run the quick tier before pushing, and the two guards.
- [x] 4.3 `AGENTS.md`: local CI before pushing (`node scripts/ci-local.mjs`), drafts and `ci:full`, the security review.

## 5. One-way and two-way doors (D8)

- [x] 5.1 `scripts/pr-door.mjs` (rules, `classify`, `label`), with tests for each rule, changeset major bumps, and a two-way PR.
- [x] 5.2 Ledger: a `door` override stage (outcome `two-way`, `--rules`), and `ready` requiring a human reviewer for a one-way door unless every matched rule is overridden.
- [x] 5.3 The `door:one-way` and `door:two-way` labels, the skill (classify at finalize, ask for the human reviewer at mark ready), and AGENTS.md.
