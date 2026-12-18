# local-ci Specification

## Purpose

Defines how a developer's machine runs Giano's CI checks before a push, for fast feedback on bugs and broken builds:
which checks run, how they are chosen, how the environment is checked first, and how a passing run is recorded. A push
is never stopped for lack of a local run.

## Requirements

### Requirement: A local runner runs the CI jobs that the branch's changes touch
`node scripts/ci-local.mjs` SHALL run, for each selected job, the same commands that the matching GitHub CI job runs.
A job SHALL be selected when it is marked `always`, or when a file changed since the merge base with the PR's base
branch matches one of its paths. There SHALL be one run: no tiers. The image builds and E2E SHALL instead be selected by
the files changed since the last green run on the branch (the nearest first-parent commit whose tree has a passing stamp,
else the merge base), and `--full` SHALL select them by the branch's changes like the other jobs.

#### Scenario: Change to one service
- **WHEN** a branch changes only files under `services/bundler/`
- **THEN** lint, the bundler job and the bundler image build run, and the wallet-api, contracts and E2E jobs do not

#### Scenario: Fix after a green run
- **WHEN** a local run passed on a branch that changes `services/bundler/`, and the next commit changes only a test under
  `packages/wallet-core/`
- **THEN** the next run does not build the bundler image or run E2E, and `--full` runs them

#### Scenario: Failing check
- **WHEN** Biome reports an error in a changed file
- **THEN** the run fails, names the lint job and its log, and writes no stamp

#### Scenario: Old tier option
- **WHEN** a developer runs `node scripts/ci-local.mjs --tier full`
- **THEN** the runner exits with a usage error that says tiers are gone and runs nothing

### Requirement: Local CI runs only checks that catch bugs and broken builds
Local CI SHALL run lint, typecheck, the builds and unit tests of packages and services, contract compilation and tests,
generated-code drift, the changeset check, Docker image builds and E2E. Policy, security-scan and release-integrity
checks SHALL NOT run locally; GitHub runs them.

#### Scenario: Broken unit test
- **WHEN** a branch changes `packages/wallet-core` and breaks one of its unit tests
- **THEN** the local run fails on that test before the push

#### Scenario: Image that no longer builds
- **WHEN** a branch changes `services/bundler` so that its Docker image fails to build
- **THEN** the local run fails on that image's build before the push

#### Scenario: Policy check
- **WHEN** a branch adds a dependency version published two days ago
- **THEN** local CI does not check the release age, and GitHub's release-age check reports it

#### Scenario: Image build only
- **WHEN** an image job runs locally
- **THEN** it builds the image and runs no signature check and no vulnerability scan

### Requirement: The manifest stays in line with GitHub CI
Every job of every workflow that runs on `pull_request` SHALL be referenced by a local manifest entry, or marked
GitHub-only with a reason. Policy, security-scan and release-integrity jobs SHALL be marked GitHub-only. A CI check SHALL
fail when a job is neither, or when the manifest names a job that does not exist.

#### Scenario: New CI job without a local entry
- **WHEN** a PR adds a job to `ci.yml` and no manifest entry references it
- **THEN** the manifest check fails and names the job

#### Scenario: Policy job
- **WHEN** the manifest check reads the `dependency-audit` job of `ci.yml`
- **THEN** it finds the job marked GitHub-only with its reason, and passes

### Requirement: The environment is checked before anything runs
Before running any job, the runner SHALL check every selected job's needs: required tools and versions, a reachable
Docker, free ports, installed dependencies matching the lockfile, and declared variables. It SHALL also check that the
remote `origin` is `appliedblockchain/giano`, since the base comparison and some jobs read `origin/<base>` as GitHub's
checkout names it. When any check fails, it
SHALL list every problem with its fix, run no job, and write no stamp.

#### Scenario: Port held by a leftover process
- **WHEN** the E2E job is selected and port 8545 is held by an old anvil
- **THEN** the runner stops before any job, and names the process holding 8545

#### Scenario: Docker not reachable
- **WHEN** the wallet-api job is selected and Docker does not answer
- **THEN** the runner stops before any job, and shows how to start OrbStack or set `DOCKER_HOST`

#### Scenario: The repository is not the remote origin
- **WHEN** the clone's `origin` is a fork and `appliedblockchain/giano` is the remote `upstream`
- **THEN** the runner stops before any job, and prints `git remote rename origin old-origin && git remote rename upstream origin`

### Requirement: Jobs run with a minimal environment
Jobs SHALL run with only `PATH`, `HOME`, `TMPDIR`, `LANG`, `TERM`, the detected `DOCKER_HOST`, `CI=true`, and the
variables the job declares. Other variables from the developer's shell SHALL NOT reach a job.

#### Scenario: Stale variable in the shell
- **WHEN** the developer's shell exports a `DATABASE_URL` from another project
- **THEN** no job sees it, and a job that needs a database URL uses the one it declares

### Requirement: A passing run is recorded per tree
A passing run SHALL write a stamp keyed by the tree of the commit it ran on, with the jobs that ran. The runner SHALL NOT
write a stamp when tracked files had uncommitted changes at the start or the end of the run.

#### Scenario: Amended message
- **WHEN** the developer amends only a commit message after a passing run
- **THEN** the stamp still applies, because the tree is unchanged

#### Scenario: Stamp from the tiered runner
- **WHEN** a tree has only a stamp written by the earlier quick or full tier
- **THEN** `verify` reports no stamp for it

### Requirement: Local CI is optional before a push, and never gates it
Local CI MAY be run before pushing, so failures are found locally, in minutes, instead of after a GitHub Actions run. The PR
pipeline SHALL NOT require it, nor E2E or image builds, before a push, and SHALL NOT forbid or discourage an agent from running
any of them when it judges them useful. No hook SHALL deny or delay a push, from Claude Code or from a terminal, whether or not a stamp exists.

#### Scenario: Push without a run
- **WHEN** a developer or an agent pushes a commit whose tree has no stamp
- **THEN** the push goes through, and GitHub CI runs as usual

### Requirement: The local result is published as a commit status
After a push through Claude, the pipeline SHALL post a `local-ci` commit status of `success` for the pushed commit when
its tree has a stamp. The status SHALL be informational: the CI watch SHALL NOT count it as a GitHub check, and no gate
SHALL require it.

#### Scenario: Full run then push
- **WHEN** a local run passed (there is no longer a separate full run) and Claude pushes that commit
- **THEN** the commit on GitHub has a `local-ci` status of `success`

#### Scenario: Only the local status exists
- **WHEN** a push has a `local-ci` status and GitHub has not queued any workflow run yet
- **THEN** the CI watch does not report CI as green
