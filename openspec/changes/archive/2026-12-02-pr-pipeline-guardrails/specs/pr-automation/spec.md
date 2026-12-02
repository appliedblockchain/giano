# Spec Delta

## ADDED Requirements

### Requirement: Finalize runs a security review after the internal review
After the internal review is addressed, finalize SHALL run the built-in `/security-review` skill as is, on a checkout
of the PR's head, unless the ledger shows a security review that covers the head. A background agent SHALL apply the
fix-or-ask rule to its findings, reply in its report, and record a `security` ledger entry. On a stacked PR it SHALL
act only on findings in files the PR changes.

#### Scenario: Injection found
- **WHEN** `/security-review` reports a command injection in a file the PR added
- **THEN** the agent fixes it with a test, pushes, and records a `security` entry with the label `ai-review:security`

#### Scenario: Finding in a lower PR of a stack
- **WHEN** a finding is in a file that only a PR lower in the stack changed
- **THEN** the agent does not change it, and lists it in its report as belonging to the lower PR

### Requirement: Agents stay within the PR's scope
A pipeline agent's commits SHALL change only files the PR already changed, their tests, a changeset, and the PR's
OpenSpec files. A push from an agent with a commit outside that scope SHALL be denied, listing the files, unless the
developer approved it.

#### Scenario: Fix reaches into an unrelated module
- **WHEN** an agent's fix for a review finding also edits a shared utility the PR never touched
- **THEN** its push is denied with the file listed, and the agent reports the change as a decision

### Requirement: Agents never weaken tests or checks on their own
Deleting or skipping a test, removing a test case or assertion, adding a suppression, adding an accepted finding,
lowering a coverage threshold, or loosening a CI step SHALL always be a decision for the developer. A push from an
agent whose commits do any of these SHALL be denied, listing what was found, unless the developer approved it.

#### Scenario: Test deleted to turn CI green
- **WHEN** the CI fixer's commit deletes a failing test file
- **THEN** its push is denied, and the agent reports the failing test with options instead

#### Scenario: Developer removes a test
- **WHEN** the developer's own push removes a test
- **THEN** the guard does not apply

### Requirement: Agents run the local checks before pushing
A pipeline agent SHALL run the local quick tier before every push, and SHALL NOT use the skip escape unless the
developer says so.

#### Scenario: CI fixer pushes a fix
- **WHEN** the CI fixer has a lint fix ready
- **THEN** it runs the local quick tier, and pushes only after it passes

### Requirement: Finalize classifies the PR as a one-way or two-way door
Finalize SHALL classify the PR as a one-way door when it changes something that can't easily be reverted (database
migrations, contract code and releases, wire formats, infrastructure, or a major release of a published package), and
as a two-way door otherwise. It SHALL label the PR `door:one-way` or `door:two-way`.

#### Scenario: Major release
- **WHEN** a PR adds a changeset with a `major` bump
- **THEN** it is labelled `door:one-way`, with the rule `major-release`

### Requirement: One-way-door PRs need a human reviewer
A one-way PR SHALL NOT be marked ready until a human reviewer is requested or has reviewed, unless the developer
overrides each matched rule, which the ledger records with their reason. A two-way PR SHALL need no human reviewer.

#### Scenario: Migration added
- **WHEN** a PR adds a file under `services/wallet-api/migrations/`
- **THEN** it is labelled `door:one-way`, and `gh pr ready` is denied until a human reviewer is requested

#### Scenario: Styling change
- **WHEN** a PR changes only `services/wallet-web` components and styles
- **THEN** it is labelled `door:two-way`, and the pipeline marks it ready with no human reviewer

#### Scenario: Developer override
- **WHEN** a PR only fixes a comment under `infra/`, and the developer says the change is trivially revertible
- **THEN** the ledger records a `door` override for the `infrastructure` rule with that reason, and the PR may be
  marked ready without a human reviewer

## MODIFIED Requirements

### Requirement: The pipeline marks the PR ready as the final step
After the Copilot stage, the pipeline SHALL mark the PR ready for review itself (`gh pr ready`) when all of these hold
on the head commit: the ledger has an internal review at level `high` and a security review that cover it, the Copilot
rounds are done, no decision is pending, the head has a `local-ci/full` status of `success`, and every GitHub check
that ran on the head passed. It SHALL tell the developer when it does. When any condition fails, it SHALL leave the PR a
draft and report what is missing.

#### Scenario: Everything clean
- **WHEN** both reviews and the Copilot rounds are done, no decision is pending, the local full tier passed and the
  GitHub checks that ran are green
- **THEN** the pipeline runs `gh pr ready`, and Docker, E2E and CodeQL then run on GitHub for the first time

#### Scenario: Decision pending
- **WHEN** a Copilot thread is waiting for the developer's decision
- **THEN** the PR stays a draft until the decision is made and applied

#### Scenario: No local full run
- **WHEN** everything else holds but the head has no `local-ci/full` status
- **THEN** the PR stays a draft, and the report says to run `node scripts/ci-local.mjs --tier full`

### Requirement: Marking ready is gated on both reviews
When Claude runs `gh pr ready`, the pipeline SHALL deny it unless the ledger shows an internal review at level `high`
and a security review that cover the head commit, and finished Copilot rounds. The denial SHALL name what is missing.
The opt-out (label `ai-pipeline:off` or `GIANO_PR_PIPELINE=off`) lifts the gate.

#### Scenario: Ready without Copilot
- **WHEN** Claude runs `gh pr ready` on a draft whose ledger has only an internal review
- **THEN** the command is denied, and the reason says the Copilot review is missing

#### Scenario: Ready without the security review
- **WHEN** Claude runs `gh pr ready` on a draft whose ledger has internal and Copilot entries but no security entry
- **THEN** the command is denied, and the reason says the security review is missing
