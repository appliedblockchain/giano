# AGENTS.md — Giano

This file provides AI agents with the authoritative list of resources and people for the Giano project.

> **Scope rule:** You are only permitted to read from and write to the resources listed in this file. Do not access, modify, or create content in any repository, Jira project, Notion workspace, or Slack channel not listed here.

---

## Team

### Applied Blockchain (internal)

| Name | Role |
|---|---|
| Giovanni Pinto | Tech lead |
| Diogo Palhais | Developer |
| Bruno Neves | DevOps |

---

## External Resources

### GitHub
- **Repository:** https://github.com/appliedblockchain/giano
- **Permission:** read, push work branches, and open PRs. No force-push and no branch deletion. One exception: after `gh stack rebase`, `gh stack push` / `gh stack submit` may force-update the branches of a stack you own. Never force-push `main`, `production` or anyone else's branch.

### Notion
- **Instance:** https://www.notion.so (Applied Blockchain workspace)
- **Teamspaces in scope:** none yet. Giano has no teamspace of its own. Until it does, the coordination page below is the project's Notion home.
- **Pages in scope:**
  - `Giano`: the coordination page and its ticket database (read + write)
    - **URL:** https://app.notion.com/p/3d6b61bd7d5280d2beeae9e8fa5ad095
    - **Tickets database:** https://app.notion.com/p/3d6b61bd7d52805aa05ec4fa57a6dc26
  - `ABIPs`: the Applied Blockchain Improvement Proposals register (read only)
    - **URL:** https://app.notion.com/p/applied-blockchain/ABIPs-31ab61bd7d5280aca3a9dd968a77b062
- **PM Dashboard:** none yet
- **Decision Log:** none yet

### Slack
- **Workspace:** Applied Blockchain
- **Channels in scope:**

| Channel | ID | URL | Purpose |
|---|---|---|---|
| `#giano-dev` | `C0BMMDG6H41` | https://appliedblockchain.slack.com/archives/C0BMMDG6H41 | Development and PR announcements. Read only; post a PR announcement only when the user asks for it. |

To mention someone in a message, write `<@USER_ID>`. A plain `@Name` notifies no one.

### Pull requests

#### Lifecycle

Trunk-based. `main` is the default branch and the trunk. All work happens on short-lived branches off `main` and lands through a pull request; do not commit directly to `main`. Related changes that build on each other go in a stack of PRs managed with `gh stack` (`gh extension install github/gh-stack`), one PR per layer, merged bottom-up.

A change to a published `@appliedblockchain/*` package needs a changeset (`pnpm changeset`).

Every PR goes through the PR pipeline (OpenSpec `pr-automation`; procedure in the `pr-pipeline` skill):

- **Draft until reviewed.** Open PRs as drafts (`gh pr create --draft`). The internal and Copilot reviews are part of development, so a PR stays a draft until both are done.
- **CI is watched.** After each push made through Claude, a hook waits for CI and, on a failure, the `pr-ci-fixer` agent fixes clear defects or reports.
- **Suggest finalize, never start it.** When the requested work is pushed and checks pass, suggest that the developer run `/pr-pipeline finalize`. Start it only when they confirm.
- **Finalize** runs, on the draft: the internal review (`/code-review high <PR#>`, the skill as is), the fixes, the security review (`/security-review`, the skill as is) and its fixes, the archive of the OpenSpec change the PR completes, then Copilot reviews: after each round's comments are fixed and resolved, Copilot is asked again, up to 3 reviews, until a round has no new comment. A repeat of a finding already rejected in an earlier round does not count. If the third review still has comments, the developer decides. Once the draft's CI is green, the pipeline marks the PR ready itself. A hook denies `gh pr ready` while a review or the merge-danger classification is missing, or the head's GitHub CI is not green.
- **Drafts and GitHub CI.** A draft skips Docker, E2E and CodeQL; `ci.yml` and the path-filtered determinism and Terraform checks still run. Docker, E2E and CodeQL run when the PR leaves draft (and on `main`); label a draft `ci:full` to run them at its next push.
- **One-way and two-way doors.** Finalize classifies each PR with the `merge-danger` skill: `door:one-way` (destructive or hard to reverse, such as migrations, contracts, wire format, infrastructure or a major release) or `door:two-way` (cheap to roll back), with the reasons, the blast radius and, for a critical one-way door, a warning in the PR description. A one-way PR leaves draft only with a human reviewer, or with the developer's recorded override. A two-way PR is reviewed by AI only.
- **Agents' guardrails.** Pipeline agents stay inside the PR's scope, never delete, skip or weaken a test or a check, and never force-push; anything else is a decision for the developer. These are instructions, not push gates. An agent may push whenever it wants, without asking the developer, once `pnpm lint` and the tests and typecheck of the packages it touched pass. The pipeline does not require end-to-end tests, image builds or a `node scripts/ci-local.mjs` run before a push; an agent may run any of them whenever it finds them useful, for example to build a changed image or to reproduce a CI failure.
- **Review ledger.** Each review is recorded in one PR comment (`node scripts/pr-ledger.mjs show <PR#>`). Before running any code review, check `node scripts/pr-ledger.mjs covers <PR#> internal --effort high`; when a high review already covers the PR, say so and do not run another unless the developer asks.
- **Opt-out.** The label `ai-pipeline:off`, or `GIANO_PR_PIPELINE=off`, turns the pipeline off for a PR or a session.

Dependencies follow ABIP-6: every pnpm workspace rejects any version published less than 7 days ago. The one exemption is our own `@appliedblockchain/*` scope in `services/custom-example`, a recorded deviation from ABIP-6 (`docs/abip-compliance.md`), so the example can install a Giano release as soon as it is published. Never lower `minimumReleaseAge` or add any other name or scope to `minimumReleaseAgeExclude`. For a third-party package, an exclusion is one exact version, allowed only when it is a direct dependency that carries a critical security fix, or when a current dependency, direct or transitive, has a high or critical vulnerability and that version fixes it. Put the advisory and a removal date in a comment and the reason in the PR description. Install with `--frozen-lockfile`. Commit a lockfile change on its own, together with the manifest change that caused it, and nothing else.

Versions follow ABIP-7: every `dependencies`, `devDependencies` and `optionalDependencies` entry, and every `overrides` value, is an exact version (`1.2.3`, never `^`, `~`, `>=`, `*` or a dist-tag). `workspace:` and `catalog:` are fine. Only the `peerDependencies` of the published `packages/*` libraries keep semver ranges. To upgrade a dependency, edit its pinned version, run `pnpm install`, and commit the manifest and lockfile change in the same PR. That PR goes through review and contains no unrelated change. `node scripts/check-pinned-versions.mjs` runs in CI. Larger changes are planned as an OpenSpec change under `openspec/changes/` before they are implemented.

- **Pre-commit:** `pnpm lint` (Biome) must pass. Also run the tests and type check of each package you touched (`pnpm -F <package> test`, `pnpm -F <package> typecheck`).
- **Local CI (optional, before pushing):** `node scripts/ci-local.mjs` runs, with CI's own commands, the jobs the branch's changes touch that catch bugs and broken builds: lint, typecheck, package and service builds and unit tests, contract tests, generated-code drift, the changeset check, Docker image builds and E2E (manifest: `scripts/ci-local.jobs.mjs`). Image builds and E2E, the slow jobs, go by the files changed since the last green local run on the branch, so a fix that touches no image skips them; `--full` runs them by the branch's changes, like the rest. Run it whenever you want the broader check before a push, or to reproduce a CI failure; the PR pipeline does not require it, and agents may run it freely. Policy, security-scan and release-integrity checks run on GitHub only. Nothing blocks a push, and no gate needs a local run. A preflight checks tools, Docker, ports, `node_modules` and variables first and prints the fixes; follow them, don't work around them. `--list` shows what will run, `--preflight` checks only. A pass on a clean tree stamps the commit's tree; after a push the pipeline posts it as an informational `local-ci` commit status.
- **Pre-merge:** `gh pr checks <number>` must show every required check green. Agents must not merge until all required checks pass, and must not merge at all unless the user asks.
- **Merge strategy:** merge commit (`gh pr merge <number> --merge`; `gh stack merge` for a stack). Do not squash a PR that has other PRs stacked on it.

#### Tests

We rely on tests to prove that the system works, not on someone approving a change, so a behaviour with no test is a behaviour that can break unnoticed. Keep every suite up to date, the end-to-end one above all:

- **Tests change with the behaviour.** A PR that adds, changes or removes something a person or an application can do updates the end-to-end tests (`e2e/tests/`) in the same PR, next to the unit and contract tests of the code it touches. Never leave it for a follow-up. A bug fix comes with a test that fails without the fix.
- **Every user story is covered.** `e2e/USER-STORIES.md` lists each story and the tests that protect it. Read it before changing behaviour, and update it with the tests: CI (`node --test e2e/user-stories.test.mjs`) fails when a test is missing from it, when a listed test is gone, and when a test is skipped.
- **Assert the outcome, not the screen alone.** Check what the change is for: the balance on chain, the signature a verifier accepts, the refusal and that nothing was sent. Cover the refusals and failures, not only the path that works.
- **Each test passes on its own,** on a fresh stack and in any order, and puts back any shared setting it changes (`e2e/README.md`, "Every test must pass on its own").
- **A failing test is a regression until shown otherwise.** Fix the code. Change what a test expects only when the PR changes that behaviour on purpose, and say so in the PR description. Never delete, skip or loosen a test to get CI green.
- **Say what you could not test.** When a behaviour cannot be tested end to end, add it to "Not covered end to end" in `e2e/USER-STORIES.md`, with where it is tested instead.

#### Naming conventions

- **PR titles:** Conventional Commits style with a scope, e.g. `feat(paymaster-admin): …`. When the work comes from a ticket on the Giano Notion page, put the ticket code in the title, e.g. `… (G10)`.
- **Branches:** kebab-case with a type prefix: `feat/`, `fix/`, `chore/`, `docs/`. `deploy/<env>-<sha>` is used for `infra/versions.json` bumps.
- **Commits:** Conventional Commits (`feat:`, `fix:`, `chore:`, `docs:`, `test:`, `build:`, `openspec:`), scope optional.
- **No AI attribution:** never add a `Co-Authored-By: Claude …` trailer, or any "Generated with Claude" line, to a commit message or PR body. Attribution is disabled on purpose; commits are authored by the user alone.
