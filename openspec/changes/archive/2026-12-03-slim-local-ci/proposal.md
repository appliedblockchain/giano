# Proposal

## Why

Local CI exists to catch a broken test, a type error, a lint error or a failed build before the push, in minutes instead
of after a GitHub Actions run. Today it also re-runs GitHub's policy, security and release-integrity gates, and a full
run needs cosign, Trivy, a packages token and a free E2E port range. On PR #379 three full runs (about 35 minutes)
failed on local environment problems and an unrelated E2E flake, and none caught a bug. GitHub runs every check anyway
once a PR leaves draft.

## What Changes

- Local CI runs only checks that catch bugs and broken builds: Biome lint, typecheck, the build and unit tests of each
  touched package and service (with the OpenAPI drift check), contract compile and `forge test`, generated ABI and
  `addresses.ts` drift, the changeset check, the unit tests of the repository's own scripts when those change, Docker
  image builds (build only), and E2E.
- These leave local CI and run on GitHub only: Dockerfile, release-age and pinned-version policies, the
  accepted-findings register, the `ci-passed` needs check, the local CI manifest mapping check, `pnpm audit`, gitleaks,
  Slither, Trivy and cosign signature checks, release determinism, storage layout and Terraform.
- **BREAKING** (developer tooling): the quick and full tiers are gone. One run selects jobs by the files the branch
  changes; `--tier` is removed. A passing run writes one stamp per tree, and the commit status is `local-ci`, not
  `local-ci/quick` or `local-ci/full`.
- The ready step no longer requires a passing local run: `pr-ledger ready` and finalize stop checking a `local-ci/full`
  status. GitHub's full CI after the PR leaves draft is the check.
- The preflight asks only for what the selected jobs use: node and pnpm, `forge` when contracts change, Docker and the
  `dhi.io` login when an image or E2E runs, and `GITHUB_TOKEN` only for the example image. cosign and Trivy are no
  longer needed.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `local-ci`: which checks run (bugs and builds only), one path-selected run instead of tiers, one stamp and one
  `local-ci` commit status per tree.
- `pr-automation`: marking a PR ready no longer requires a local full run; agents run the one local CI run before
  pushing.

## Impact

- `scripts/ci-local.mjs` (tiers removed, stamp and `verify` without a tier), `scripts/ci-local.jobs.mjs` (dropped jobs
  marked GitHub-only with a reason, image and E2E jobs without the cosign and Trivy steps, path-selected script tests),
  `scripts/check-ci-local.mjs` and the tests of all three.
- `scripts/pr-ledger.mjs` (readiness without `local-ci/full`), `.claude/hooks/pr-pipeline.mjs` (posts and ignores
  `local-ci`), and their tests.
- `.claude/skills/pr-pipeline/SKILL.md`, `.claude/agents/pr-ci-fixer.md`, `.claude/agents/pr-review-fixer.md`,
  `AGENTS.md`.
- No change to GitHub workflows: every check still runs there.
