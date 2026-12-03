# Tasks

## 1. Job manifest

- [x] 1.1 In `scripts/ci-local.jobs.mjs`, mark `dockerfile-policy`, `release-age-policy`, `pinned-versions`, `accepted-findings`, `ci-gate`, `dependency-audit`, `secret-scan`, `solidity-analysis`, `determinism`, `storage-layout` and `terraform` GitHub-only with their reasons and no run steps (design D1, D2); verify `node scripts/check-ci-local.mjs` passes
- [x] 1.2 Make `pr-pipeline` and `ci-local-manifest` path-selected, with `ci-local-manifest` running only the unit tests; verify `node scripts/ci-local.mjs --list` on a branch that changes only `services/bundler/` selects neither
- [x] 1.3 Reduce the image jobs to the build (no signature check, scan or findings check; scan inputs out of their paths) and drop the signature step from `e2e`; verify `--list` and `--preflight` no longer ask for cosign, Trivy or `jq`
- [x] 1.4 Remove `tier` from every entry and the unused tool definitions; update `scripts/ci-local.test.mjs` and `scripts/check-ci-local.test.mjs` for the new set, and verify both pass

## 2. Runner

- [x] 2.1 Remove tiers from `scripts/ci-local.mjs`: selection by `always` and paths only, jobs without Docker first (`--jobs N`), Docker jobs last one at a time, `--tier` rejected with a message (design D3); verify with unit tests for selection, ordering and the `--tier` error
- [x] 2.2 Write stamps without a tier and with `version: 2`, and make `verify` tier-free and version-2 only (design D4); verify with unit tests, including an old tiered stamp that no longer counts
- [x] 2.3 Update the runner's header comment, `--help` text and `--list` output; verify `node scripts/ci-local.mjs --help` and `--list` read correctly

## 3. Pipeline

- [x] 3.1 In `.claude/hooks/pr-pipeline.mjs`, post one `local-ci` status and have the CI watch ignore `local-ci` and `local-ci/*` contexts without a workflow; update `publish-local-ci`; verify with hook unit tests
- [x] 3.2 In `scripts/pr-ledger.mjs`, drop the `local-ci/full` condition from `readiness()` and the ready gate (design D5); verify with ledger unit tests that a PR with no local status can be marked ready
- [x] 3.3 Update `.claude/skills/pr-pipeline/SKILL.md` (no tiers, no full run in step 7, no `publish-local-ci` step), both agent definitions and `AGENTS.md`; verify `grep -rn "tier\|local-ci/full"` finds no stale reference outside archived changes

## 4. Integration

- [x] 4.1 Run `node scripts/ci-local.mjs` on this branch and confirm the jobs it selects, the stamp it writes, and `node scripts/ci-local.mjs verify`
- [x] 4.2 Push, and confirm the PR gets a `local-ci` status and that the CI watch waits for GitHub's checks

## Workflow follow-up

- Sync the delta specs into `openspec/specs/local-ci` and `openspec/specs/pr-automation`, and archive the change, before PR #379 is marked ready.
