# local-ci Specification

## Purpose

Defines how a developer's machine runs Giano's CI checks before a push: which checks run, how they are chosen, how the
environment is checked first, how a passing run is recorded, and how pushes without one are stopped.

## Requirements

### Requirement: A local runner runs the CI jobs that the branch's changes touch
`node scripts/ci-local.mjs` SHALL run, for each selected job, the same commands that the matching GitHub CI job runs.
A job SHALL be selected when it is marked `always`, or when a file changed since the merge base with the PR's base
branch matches one of its paths. The quick tier SHALL run the selected quick jobs; the full tier SHALL run the selected
quick and full jobs.

#### Scenario: Change to one service
- **WHEN** a branch changes only files under `services/bundler/` and the full tier runs
- **THEN** the always-run quick jobs and the bundler job run, and the wallet-api, contracts and E2E jobs do not

#### Scenario: Failing check
- **WHEN** Biome reports an error in a changed file
- **THEN** the run fails, names the lint job and its log, and writes no stamp

### Requirement: The manifest stays in line with GitHub CI
Every job of every workflow that runs on `pull_request` SHALL be referenced by a local manifest entry, or marked
GitHub-only with a reason. A CI check SHALL fail when a job is neither, or when the manifest names a job that does not
exist.

#### Scenario: New CI job without a local entry
- **WHEN** a PR adds a job to `ci.yml` and no manifest entry references it
- **THEN** the manifest check fails and names the job

### Requirement: The environment is checked before anything runs
Before running any job, the runner SHALL check every selected job's needs: required tools and versions, a reachable
Docker, free ports, installed dependencies matching the lockfile, and declared variables. When any check fails, it
SHALL list every problem with its fix, run no job, and write no stamp.

#### Scenario: Port held by a leftover process
- **WHEN** the E2E job is selected and port 8545 is held by an old anvil
- **THEN** the runner stops before any job, and names the process holding 8545

#### Scenario: Docker not reachable
- **WHEN** the wallet-api job is selected and Docker does not answer
- **THEN** the runner stops before any job, and shows how to start OrbStack or set `DOCKER_HOST`

### Requirement: Jobs run with a minimal environment
Jobs SHALL run with only `PATH`, `HOME`, `TMPDIR`, `LANG`, `TERM`, the detected `DOCKER_HOST`, `CI=true`, and the
variables the job declares. Other variables from the developer's shell SHALL NOT reach a job.

#### Scenario: Stale variable in the shell
- **WHEN** the developer's shell exports a `DATABASE_URL` from another project
- **THEN** no job sees it, and a job that needs a database URL uses the one it declares

### Requirement: A passing run is recorded per tree
A passing run SHALL write a stamp keyed by the tree of the commit it ran on, with the tier and the jobs that ran. A full
stamp SHALL also count as quick. The runner SHALL NOT write a stamp when tracked files have uncommitted changes.

#### Scenario: Amended message
- **WHEN** the developer amends only a commit message after a passing run
- **THEN** the stamp still applies, because the tree is unchanged

### Requirement: Pushes need a local quick pass
A push of a branch, through Claude Code or from a terminal, SHALL be stopped when the pushed commit's tree has no
passing quick-tier stamp, unless `GIANO_LOCAL_CI=skip` is set. Claude SHALL set it only when the developer says so.

#### Scenario: Push without a run
- **WHEN** Claude runs `git push` on a commit whose tree has no stamp
- **THEN** the push is denied, with the command to run the local checks

#### Scenario: Terminal push
- **WHEN** a developer pushes from a terminal without a stamp
- **THEN** the git `pre-push` hook stops the push with the same message

### Requirement: The local result is published as a commit status
After a push through Claude, the pipeline SHALL post a `local-ci/quick` or `local-ci/full` commit status of `success`
for the pushed commit when its tree has a stamp of that tier.

#### Scenario: Full run then push
- **WHEN** a full-tier run passed and Claude pushes that commit
- **THEN** the commit on GitHub has a `local-ci/full` status of `success`
