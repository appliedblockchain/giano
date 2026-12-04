# Design

## Context

See proposal.md for why. Today `scripts/ci-local.jobs.mjs` holds 35 entries: 21 local jobs split into a quick tier
(11 jobs, mostly `always`) and a full tier, plus GitHub-only entries. `scripts/ci-local.mjs` selects jobs by tier and
changed paths, runs quick jobs in parallel and full jobs one by one, and writes a stamp with the tier. The hook posts
`local-ci/quick` and `local-ci/full` after a push, and `pr-ledger ready` requires `local-ci/full`.
`scripts/check-ci-local.mjs` (run by `ci.yml`'s `ci-local` job) fails when a `pull_request` job has no manifest entry.

## Goals / Non-Goals

**Goals:**
- A local run that fails on what would make a feature's CI fail: tests, lint, types, builds, images, E2E.
- A preflight that asks only for what those jobs use.

**Non-Goals:**
- Changing any GitHub workflow. Every dropped check still runs on GitHub.
- Making E2E or the image builds faster.
- A way to skip single jobs (`--skip`); revisit after the pipeline has run on a few PRs.

## Decisions

### D1. The job set

| Manifest entry | Local | Change |
|---|---|---|
| `lint` | yes, always | none |
| `packages` (builds, unit tests, typecheck, drift, changesets) | yes, by paths | none |
| `wallet-api`, `bundler`, `custom-example` | yes, by paths | none |
| `generated-drift`, `forge` | yes, by paths | none |
| `pr-pipeline` | yes, by paths | `always` becomes paths: `.claude/hooks/`, `scripts/pr-ledger*` |
| `ci-local-manifest` | yes, by paths | unit tests only; paths `scripts/ci-local*`, `scripts/check-ci-local*`. The mapping check stays in `ci.yml` |
| `e2e` | yes, by paths | drops "Verify the DHI base signatures" |
| `docker-*` (8 images) | yes, by paths | build only: drops the signature check, the Trivy scan and the findings check; the scan inputs leave its paths |
| `dockerfile-policy`, `release-age-policy`, `pinned-versions`, `accepted-findings`, `ci-gate`, `dependency-audit`, `secret-scan`, `solidity-analysis`, `determinism`, `storage-layout`, `terraform` | no | become GitHub-only, each with its reason |

Alternative: keep them as an opt-in `--all`. Rejected: the developer wants local CI for fast feedback, and GitHub
already runs them; an opt-in would keep cosign, Trivy and their pins in the manifest for little use.

### D2. Dropped jobs stay in the manifest as GitHub-only

They keep their `ci` reference and get `githubOnly` with the reason ("policy check: runs on GitHub", "security scan:
runs on GitHub", "release integrity: runs on GitHub"). The manifest check then still proves every `pull_request` job is
accounted for, and a future CI job still has to be placed on one side. Their `run` steps are deleted, as the check
requires.

### D3. One run, ordered by cost

`tier` leaves the entries and the runner. Jobs that need Docker (`needs.docker`: wallet-api, bundler, E2E, the images)
run last, one at a time; the others run first, `--jobs N` at a time. This keeps the existing two-phase scheduler and
reports a lint or unit-test failure before the slow jobs start. `--tier` is rejected with a message that tiers are gone.
`--list` prints the selected jobs and why.

### D4. Stamp and status

The stamp drops its tier and gets `version: 2`, at the same path. `verify` takes no tier and accepts only version 2, so a
stamp from the tiered runner, which may have covered fewer jobs, does not count. The hook posts one context, `local-ci`.
The CI watch ignores any status context that is `local-ci` or starts with `local-ci/` and has no workflow, so old
statuses on open PRs are ignored too.

### D5. Ready no longer needs a local run

`readiness()` drops the `localCiFull` condition and `LOCAL_CI_FULL`; the ready gate in the hook stops reading the
status. Finalize step 7 no longer runs local CI or `publish-local-ci`: the PR goes ready once the reviews, the Copilot
rounds and GitHub's draft CI are done, and Docker, E2E and CodeQL then run on GitHub. `publish-local-ci` stays as a
manual command.

### D6. Preflight follows the job set

The preflight already derives tools, ports, logins and variables from the selected jobs' `needs`. Removing the jobs and
steps above removes cosign, Trivy, `jq` and `curl` where only they used them. `GITHUB_TOKEN` stays declared on the
example image only.

## Risks / Trade-offs

- [A policy or security failure is found only on GitHub] → These rarely fail during feature work; GitHub's draft CI
  (`ci.yml`) still runs the policy jobs on every push, so they show up within minutes of the push.
- [E2E and the images make an agent's push slower when packages change] → They are the checks most likely to catch a
  real bug. The cheap jobs run first, so most failures still show up in a minute or two.
- [An old quick or full stamp no longer counts] → One extra run on branches that were stamped before the change.

## Migration Plan

Land with PR #379. Developers run `node scripts/ci-local.mjs` as before, without `--tier`. Old stamps and old
`local-ci/*` statuses are ignored. Rollback is reverting the commits.
