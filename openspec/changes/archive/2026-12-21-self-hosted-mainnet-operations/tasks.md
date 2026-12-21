# Tasks

## 1. The self-hosted marker in the record

- [x] 1.1 Add the optional `selfHosted` field to `DeploymentRecord` in `deploy/records.ts`, and a helper that activates self-hosted mode from a marked record. The helper refuses a marked record with no deployer, and `activateSelfHosted` refuses a Giano canonical deployer and a rehearsal. Verify with unit tests in `deploy/self-hosted.test.ts`: an unmarked record activates nothing, a marked record activates its deployer, and each refusal case refuses.
- [x] 1.2 In `deploy/cli.ts`, make `core --self-hosted` refuse a record that names another deployer, and on success set `deployer` and `selfHosted: true`, also when nothing was deployed. Verify with a unit test of the record check, and in the integration test (task 4.1).

## 2. Later operations read the marker

- [x] 2.1 In `deploy/cli.ts` `deployerContext`, activate from the record for `core` (no flag, with or without a key) and `upgrade`. Change the `selfHostedProblem` text for other commands in `deploy/preflight.ts` to say they read the deployer from the record. Verify with the `selfHostedProblem` unit tests.
- [x] 2.2 In `deploy/plan.ts` `upgradeDeviation`, name the recorded self-hosted deployer in the mainnet refusal when self-hosted mode is active. Verify with a unit test in `deploy/self-hosted.test.ts`: the operator's key gives no deviation, and another key is refused with the self-hosted message.
- [x] 2.3 In `deploy/operations.ts`, activate from the record before `planCore`, and report a refusal as an `OperatorError`. Verify with a test that a marked mainnet record passes the canonical deployer gate while `DEPLOYERS.mainnet` is null (`deploy/operations.test.ts` or `deploy/provision-wrapper.test.ts`, whichever already covers the gate).
- [x] 2.4 In `scripts/doctor.ts`, activate from the record in `doctorChain`, so `reportPlacement` compares with the recorded deployer. Verify with a unit test that a marked mainnet record gives no undeclared deviation for addresses at the deployer's CREATE3 addresses.

## 3. Documentation and release

- [x] 3.1 Update the self-hosted parts of `deploy/contracts/README.md` (including the "mainnet upgrade refuses a non-canonical key" line), `specs/INTEGRATION.md`, the `deploy/cli.ts` header and the `SELF_HOSTED` comment in `scripts/deployer-entrypoint.mjs`. Include the one-time rerun for records written by 9.4.x. Verify by reading the changed sections against the spec delta.
- [x] 3.2 Add a minor changeset for `@appliedblockchain/giano-contracts`. Verify that `pnpm changeset status` lists it.

## 4. Integration check

- [x] 4.1 Extend `deploy/self-hosted.integration.test.ts` (anvil, chain 19937 as a mainnet): after `core --self-hosted`, the record is marked; `core` without the flag and without a key verifies; `upgrade --contract paymaster` with the same key deploys the target at its own versioned address; `upgrade` with another key is refused; `upgrade --self-hosted` is refused with the new message. Verify that the test passes with `pnpm -F @appliedblockchain/giano-contracts test`, or with the integration test command the package uses.
- [x] 4.2 Run `pnpm lint` and the contracts package's typecheck and tests, and verify that they pass.

## 5. Review fixes

- [x] 5.1 In `deploy/preflight.ts` `selfHostedRecordProblem`, refuse a record with no deployer that lists a contract or upgrade target away from the signer's CREATE3 address for its label and from the profile's override (a verify-only run's record). Verify with unit tests in `deploy/self-hosted.test.ts` and a step in `deploy/self-hosted.integration.test.ts`.
- [x] 5.2 In `deploy/cli.ts` `deployerContext`, refuse `core` without the flag on a marked record when the signing key is not the recorded deployer, before planning. Verify with a step in `deploy/self-hosted.integration.test.ts`: the run is refused and the record is unchanged.

## Workflow follow-up

- Open a draft PR `feat(contracts): self-hosted mainnet provision, upgrade and doctor (G62)`, and run the PR pipeline. The PR is a one-way door, so it needs a human reviewer.
- Archive the change during `/pr-pipeline finalize`.
