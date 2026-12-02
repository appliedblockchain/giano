# Spec Delta

## MODIFIED Requirements

### Requirement: The pull-request section documents the conventions the team actually enforces
The `### Pull requests` section SHALL describe the conventions that are enforced or expected in this repository, and no
other project's:
- the branching model: work branches off `main`, with `production` as the protected release branch once ABIP-1 lands;
- the PR lifecycle: open as a draft. When the work looks done, suggest that the developer run
  `/pr-pipeline finalize`, and never start it without their confirmation. Finalize runs the internal review
  (`/code-review high`), archives the OpenSpec change the PR completes, then runs the Copilot review, all on the draft.
  The pipeline marks the PR ready only after both reviews (`pr-automation`);
- the review ledger: before running any code review, read the PR's ledger (`node scripts/pr-ledger.mjs covers`), and
  when a high review already covers the PR, say so instead of running another;
- the pre-commit command (`pnpm lint`, which is Biome);
- the pre-merge check (`gh pr checks`, which must be all green; agents never merge on red);
- the merge strategy;
- the naming conventions for PR titles, branches (`feat/`, `fix/`, `chore/`, `docs/`) and commits (Conventional
  Commits);
- the rule that commits and PR bodies carry no AI attribution trailer.

When one of these conventions changes, `AGENTS.md` SHALL be updated in the same PR.

#### Scenario: Attribution rule survives the move
- **WHEN** an agent reads the repository's instructions after the change
- **THEN** it finds the rule that commits and PR bodies carry no `Co-Authored-By: Claude` trailer or "Generated with
  Claude" line, in `AGENTS.md`

#### Scenario: Convention change without an AGENTS.md update
- **WHEN** a PR changes the release-branch model, for example by adding the ABIP-1 `production` branch
- **THEN** the same PR updates the lifecycle in `AGENTS.md`

#### Scenario: Agent asked to review an already-reviewed PR
- **WHEN** an agent that has only read `AGENTS.md` is asked to review a PR whose ledger has a high internal review
  covering the head
- **THEN** it reports the existing review (commit and outcome) and does not start a new one unless the user confirms
