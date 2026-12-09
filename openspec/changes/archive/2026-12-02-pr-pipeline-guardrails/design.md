# Design

## Context

See `proposal.md`. The current state that shapes the design:

- **The pipeline (`pr-automation`, #379).**
  - Hooks in `.claude/hooks/pr-pipeline.mjs`: `pre-bash` (push guard, ready gate), `post-bash`, `wait`, and
    `post-bash-failure`.
  - The ledger in `scripts/pr-ledger.mjs`, the `pr-pipeline` skill, and the agents `pr-ci-fixer` and
    `pr-review-fixer`.
  - Hook input carries `agent_id` for a subagent's tool calls, so a hook can apply rules to agents only.
- **GitHub CI.**
  - `ci.yml` runs on every PR: about 15 jobs (Biome, the typecheck and package build chain, policy scripts, audit,
    gitleaks, Slither, wallet-api with testcontainers, bundler with anvil, custom-example, solc drift, Foundry tests
    and coverage) and the `ci-passed` gate.
  - `docker.yml` builds 8 images on 2 architectures, with Trivy, on every PR.
  - `e2e.yml` runs two Playwright legs and the reference demo, starting the stack with `docker compose`.
  - `codeql.yml` runs on every PR.
  - `determinism.yml` runs on contract paths only.
- **`/security-review` (tested 2026-12-02 on Claude Code 2.1.333).**
  - The model can call it through the Skill tool. It takes no arguments.
  - It reviews `git diff <origin default branch>...HEAD` of the current checkout.
  - It runs inside the calling context, with its own subagents: one to find vulnerabilities, then one per finding to
    filter false positives.
  - It returns findings as text: `# Vuln N: <title>: <file>:<line>`, with severity, category, confidence and a
    description.
  - It isn't documented beyond the commands list.
- **Known local pitfalls** (team notes):
  - testcontainers need `DOCKER_HOST` set to OrbStack's socket;
  - leftover dev processes hold ports 8545, 4400, 4401 and 8082;
  - the global `tsc` shim is broken, so tools must run from the package's own `node_modules/.bin`;
  - a stale variable in the shell changes test results.

## Goals / Non-Goals

**Goals:**
- A push through Claude or a terminal never reaches GitHub without a local quick-tier pass on its exact tree.
- Local runs fail on the environment before running anything, with fixes, not after a test times out.
- Docker, E2E and CodeQL run once per PR on GitHub, not on every draft push, and still gate merge.
- Agents cannot widen scope or weaken tests without the developer's decision, enforced by checks, not only by
  instructions.

**Non-Goals:**
- Replacing GitHub CI. It stays the authority for merging.
- Reproducing the Linux runners exactly. Local is an early warning.
- Guarding developers' own pushes against scope or test changes. Developers decide those.

## Decisions

### D1. One runner, a manifest, two tiers

`scripts/ci-local.mjs` reads `scripts/ci-local.jobs.mjs`, an exported array of jobs:

```js
{ id: "wallet-api", ci: ["ci.yml#wallet-api"], tier: "full",
  paths: ["services/wallet-api/", "packages/"], always: false,
  needs: { tools: ["docker"], docker: true, env: [], ports: [] },
  env: { CI: "true" },
  run: [["pnpm", "--filter", "@appliedblockchain/giano-contracts", "build:ts"], ...] }
```

- **Selection.** A job runs when it is `always`, or when a changed file matches one of its `paths` (prefixes). Changed
  files are `git diff --name-only $(git merge-base origin/<base> HEAD) HEAD`, with `<base>` from the PR or `main`.
  `--tier quick` runs the selected quick jobs. `--tier full` runs the selected quick and full jobs.
- **Commands.** Each `run` is the CI job's own command list, in its order, so a local pass means the same commands
  passed. Where CI builds dependencies first, so does the job.
- **GitHub only.** A CI job that cannot run locally is listed with `githubOnly: "<reason>"`: CodeQL, the
  `ci-passed` gate, the Docker `merge`/publish jobs, and the amd64 image leg on Apple silicon.
- **Drift check.** `scripts/check-ci-local.mjs`, with tests, parses every workflow under `.github/workflows` that
  runs on `pull_request`. It fails when a job id is neither referenced by a manifest entry's `ci` nor marked
  `githubOnly`, or when the manifest names a job that no longer exists. `ci.yml` runs it, and it joins the `ci-passed`
  needs.
- **Clean tree.** The runner refuses to stamp when tracked files have uncommitted changes, because the stamp must
  describe the tree being pushed. It warns about untracked files under the selected jobs' paths.
- **Speed.** Jobs run one after another by default, quick jobs first. `--jobs N` runs independent quick jobs in
  parallel. The first failure stops the run unless `--keep-going` is given. Output goes to
  `<common-dir>/pr-pipeline/ci-local/logs/<tree>/<job>.log`, and the summary shows the log path of each failure.

### D2. Preflight and a minimal environment

Before running any job, the runner checks every selected job's `needs`:

| Need | Check | Fix shown |
|---|---|---|
| `tools` | each binary on `PATH`, with its version when the manifest pins one (forge, anvil, gitleaks, trivy, slither, playwright browsers) | the install command or the pinned version |
| `docker` | `docker info` succeeds within 10 s, using `DOCKER_HOST` when set, or the OrbStack socket when that exists | "start OrbStack" or the `export DOCKER_HOST=…` line |
| `ports` | each port is free | the PID and command holding it |
| dependencies | `node_modules/.pnpm/lock.yaml` matches `pnpm-lock.yaml` for each workspace the jobs use | `pnpm install --frozen-lockfile` |
| `env` | each declared variable is set, or has a default in the manifest | where the value comes from (1Password item name, `.env.example`), never a value |

A failed preflight prints every problem at once, runs nothing, writes no stamp, and exits 3. `--preflight` runs only
the preflight.

Jobs run with a minimal environment: `PATH`, `HOME`, `TMPDIR`, `LANG`, `TERM`, `DOCKER_HOST` (as detected), `CI=true`,
and the job's declared `env` and `needs.env` variables. Nothing else from the developer's shell reaches a job, so a stale
`DATABASE_URL` or `RPC_URL` cannot change the result.

### D3. Stamps, push enforcement and commit statuses

- **The stamp.** A passing run writes `<git-common-dir>/pr-pipeline/ci-local/<tree>.json`:

  ```json
  { "tree": "…", "head": "…", "base": "origin/main", "tier": "full",
    "jobs": [{ "id": "lint", "status": "pass" }, …], "at": "…", "version": 1 }
  ```

  It is keyed by tree, so amending a message or a rebase that doesn't change content keeps it valid. A full stamp
  also satisfies quick.
- **Verify.** `node scripts/ci-local.mjs verify --tier quick|full [--rev <rev>] [--json]` exits 0 when a passing
  stamp of that tier exists for the revision's tree, and 1 otherwise, saying which.
- **Claude pushes.** The `pre-bash` push guard runs `verify --tier quick --rev <push source>` for every push it
  inspects, agents included. Without a stamp, it denies: "run `node scripts/ci-local.mjs` first". It runs `verify`
  only, never the checks, because the hook has a 60 s limit.
- **Terminal pushes.** `.githooks/pre-push` runs the same `verify` for each pushed ref that updates a branch. The
  root `package.json` `prepare` script runs `git config core.hooksPath .githooks`, so `pnpm install` installs it. The
  repository has no other git hooks. A checkout with hooks of its own (`core.hooksPath` set elsewhere, or hooks in
  `.git/hooks`) keeps them: `prepare` leaves it alone and prints how to install ours.
- **Escape.** `GIANO_LOCAL_CI=skip` lets a push through without a stamp, with a warning. Claude may use it only when
  the developer says so.
- **Commit statuses.** After a push through Claude, `post-bash` posts `local-ci/quick` or `local-ci/full`
  (`success`, with the job list in the description) for the pushed commit when its tree has a stamp. It uses
  `gh api -X POST repos/{owner}/{repo}/statuses/<sha>`. Teammates and the ready gate read the result from GitHub,
  not from one laptop.

### D4. Heavy workflows skip drafts

`docker.yml`, `e2e.yml` and `codeql.yml` limit their `pull_request` trigger to `opened`, `synchronize`,
`reopened` and `ready_for_review`. Each PR job (the Docker `setup` job, which the build depends on, the Playwright legs
and their summary job, and CodeQL `analyze`) gets the condition

```yaml
if: github.event_name != 'pull_request' || !github.event.pull_request.draft || contains(github.event.pull_request.labels.*.name, 'ci:full')
```

- **No `labeled` trigger.** The pipeline adds labels itself (`ai-review:*`). Each `labeled` event would start a run in
  the workflow's concurrency group that cancels the in-progress real run (`cancel-in-progress`), and would leave skipped
  checks on the commit. So `ci:full` takes effect on the next push to the draft, or at once with
  `gh workflow run <workflow> --ref <branch>`.
- **The E2E summary job.** "Two-tenant Playwright suite" runs `if: always()`. It gets the same condition, so a draft
  shows it as skipped rather than failed.
- **Unchanged.** Pushes to `main`, tags and the schedule.
- **Merge stays gated.** A draft can't be merged, and leaving draft triggers a full run, so the required checks still
  gate merge.
- **The ready gate.** Before marking a PR ready, `ready` requires the head to have `local-ci/full` = `success`, and
  every GitHub check that ran on the head to be green or skipped. The heavy jobs then run once, after the PR leaves
  draft. If they fail, the CI watch wakes the session and `pr-ci-fixer` handles it, as for any red CI.
- **Spec change.** This changes `ci-security-gates`: CodeQL and the image scan run on non-draft PRs, `ci:full` drafts
  and `main`, instead of on every pull request.

### D5. Security review stage

Finalize gains a stage between the internal review and the archive:

1. `covers <PR> security` (ledger, same coverage rules as internal). When it's covered, say so and skip.
2. Otherwise, the main session checks the PR's head out in its own checkout (it must be on the PR branch, up to date
   with origin), notes the head SHA, and invokes the Skill tool with `skill: "security-review"` and no arguments,
   exactly as a developer types `/security-review`. No review prompt of its own.
3. It sends the findings verbatim to `pr-review-fixer`, stage `security`. Same fix-or-ask rule, same report.
   - **Stacked PRs.** The skill diffs against the default branch, so a stacked PR's review includes the PRs below it.
     The fixer acts only on findings in files this PR changes, and lists the rest as "belongs to a lower PR" without
     fixing them.
   - **Decisions.** Security fixes often change behaviour, and the usual decision list applies.
4. The fixer records `--stage security --sha <reviewed>`, and `record` adds the label `ai-review:security`. `ready`
   requires `security` to be covered and to have no decisions pending, like `internal`.

The skill runs in the main session's context, unlike `/code-review`. That costs context in the session, and is
accepted so that the skill runs unmodified.

### D6. Scope guard

**The rule.** A pipeline agent's commit may change only files that the PR already changed (`git diff --name-only
<merge-base>..<head before the agent's first commit>`), plus:
- test files next to them (`*.test.*`, `*.spec.*`, `test/`, `tests/` in the same package);
- `.changeset/*`;
- the PR's OpenSpec change folder, and `openspec/specs/` during the archive.

Any other file is out of scope. The fix becomes a decision, or a follow-up suggestion in the report.

**Enforcement.** `pre-bash`, for a push from a subagent (`agent_id` set), runs the scope check on the commits being
pushed (`origin/<branch>..<source>`). It denies when any commit touches an out-of-scope file, and lists the files.
After the developer approves, the agent pushes with `GIANO_SCOPE_APPROVED=1` in that command. The check lives in
`scripts/pr-guards.mjs scope --rev <source>`, so agents can run it before committing. A push with several refspecs is
checked for each branch it updates. `pre-bash` runs before the command, so it denies a subagent's push in the same
Bash call as a `git commit`, `rebase`, `reset` or other command that moves HEAD: their commits would go unchecked.

### D7. Test-integrity guard

**The rule.** Each of these is always a decision, never a fix:
- deleting a test file, removing a test case or an assertion;
- adding `.skip`, `.only`, `.todo`, a `skipIf` or `runIf` modifier, a `skip`/`todo`/`only` option, `xit`/`xdescribe`,
  `test.fails`;
- adding a suppression: `@ts-ignore`, `@ts-expect-error`, `biome-ignore`, `eslint-disable`, `// slither-disable`,
  `nosemgrep`;
- an entry in `security/accepted-findings.json`;
- lowering a coverage threshold (`scripts/check-coverage.mjs`, Foundry and Vitest thresholds);
- changing a test runner's config (Vitest, Jest, Playwright: thresholds, include/exclude, `testIgnore`, retries) or a
  security scanner's (`.gitleaks.toml`, `slither.config.json`);
- adding `continue-on-error`, `|| true` in a workflow, or removing a CI step.

**Enforcement.** `pre-bash`, for a subagent's push, runs `scripts/pr-guards.mjs test-guard --rev <source>` on the
pushed commits' diff. It denies with the hits. It looks at:
- deleted test files;
- the count of `it(`/`test(`/`function test` in changed test files, before and after;
- added lines matching the patterns above;
- changes to the threshold files and to workflow files.

After the developer approves, the push carries `GIANO_TEST_CHANGE_APPROVED=1`. Developers' own pushes are not checked.

### D8. One-way and two-way doors

Added after the stand-up (Rui's suggestion, from Matt Pocock): a PR that can't easily be reverted is a **one-way door**
and needs a human reviewer. Every other PR is a **two-way door** and can be reviewed by AI alone. The definition is the
revert test, not a fuzzy judgement of risk.

- **Rules.** `scripts/pr-door.mjs` classifies a PR from its changed files and changesets. Each rule has an id and a
  reason. Any match makes the PR one-way:
  - `db-migration`: `services/wallet-api/migrations/`, which is applied to live data;
  - `contracts`: `packages/contracts/src/`, `releases/`, `storage-layout/`, `deployments/`,
    `address-overrides.json` and `release-fingerprints.ts` (bytecode, CREATE2 addresses, upgrade layout);
  - `wire-format`: `services/wallet-api/openapi/` and `packages/wallet-transport/src/`, which deployed clients
    already speak;
  - `infrastructure`: `infra/`, `deploy/helm/`, `deploy/chains/`, and `.github/workflows/release.yml` and
    `deploy.yml`;
  - `major-release`: a changeset with a `major` bump, because a published npm version can't be unpublished.
- **Labels.** Finalize starts by classifying the PR and setting `door:one-way` or `door:two-way`
  (`node scripts/pr-door.mjs label <PR>`), so reviewers can filter on it.
- **The gate.** `ready` computes the door from the current diff, so a later push that adds a migration is caught. It
  reads the PR's files from `gh api pulls/<PR>/files` (GitHub refuses `gh pr diff` for a large PR) and fails closed
  when the list cannot be read or is shorter than the PR's file count. A one-way PR needs a human reviewer before it
  may leave draft: a requested user or team other than Copilot, or an approving or change-requesting review, by
  someone other than the PR's author (the Copilot stage's replies are the author's comment reviews). At step 7, the
  session asks the developer whom to request and runs `gh pr edit <PR> --add-reviewer <login>`.
- **Override.** When the developer decides that a matched rule doesn't apply ("this infra change is a comment"), the
  session records `record <PR> --stage door --sha <head> --outcome two-way --rules <ids> --notes "<their reason>"`. The
  override covers those rule ids only. A new one-way rule matched later needs its own decision. Agents never record an
  override.

## Risks / Trade-offs

- **Door rules are path-based.** A one-way change in an unexpected place (a data backfill in application code) is
  missed, and a harmless edit under `infra/` is flagged. The first costs a missed human review; the second costs one
  override. The rule list lives in one file and grows as such cases appear.

- **Local differs from Linux.** A local pass can still fail on GitHub: native modules, timing, amd64 images. GitHub
  stays the authority, and the CI watch still runs after every push.
- **Developer time.** The quick tier adds minutes before each push. Pushing less often (batching commits) offsets it.
  The `skip` escape exists for emergencies.
- **Heavy checks run later.** A Docker or E2E problem now surfaces when the PR leaves draft, after the reviews.
  `ci:full` brings it forward for risky drafts. The local full tier runs the native-architecture image builds, Trivy
  and E2E before marking ready.
- **Guards are heuristics.** The test-integrity patterns can miss a weakened assertion written in a new way, and can
  flag a legitimate rename. They catch the common cases, and the instructions cover the rest. A false positive costs
  one question to the developer.
- **The `/security-review` output isn't documented.** If its format changes, the fixer still gets the text verbatim.
  Nothing parses it.
