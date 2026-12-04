# Spec Delta

## MODIFIED Requirements

### Requirement: The pipeline marks the PR ready as the final step
After the Copilot stage, the pipeline SHALL mark the PR ready for review itself (`gh pr ready`) when all of these hold
on the head commit: the ledger has an internal review at level `high` and a security review that cover it, the Copilot
rounds are done (the last round had no new comment and still covers the head, or the developer accepted the PR), no
decision is pending, and every GitHub check that ran on the head passed. It SHALL tell the developer when it does. When
any condition fails, it SHALL leave the PR a draft and report what is missing.

#### Scenario: Everything clean
- **WHEN** both reviews and the Copilot rounds are done, no decision is pending, and the GitHub checks that ran are
  green
- **THEN** the pipeline runs `gh pr ready` and reports the PR as ready for review with its ledger entries, and Docker,
  E2E and CodeQL then run on GitHub for the first time

#### Scenario: Decision pending
- **WHEN** a Copilot thread is waiting for the developer's decision
- **THEN** the PR stays a draft until the decision is made and applied

#### Scenario: No local full run
- **WHEN** everything else holds and the head has no local CI status (`local-ci`, or the earlier `local-ci/full`)
- **THEN** the pipeline marks the PR ready: the local run is not a condition

### Requirement: Agents run the local checks before pushing
A pipeline agent SHALL run local CI (`node scripts/ci-local.mjs`) before every push, so that failures show up in minutes
instead of after a GitHub Actions run, and SHALL push as soon as it passes. Nothing SHALL block or delay a push.

#### Scenario: CI fixer pushes a fix
- **WHEN** the CI fixer has a lint fix ready
- **THEN** it runs local CI, and pushes right after it passes
