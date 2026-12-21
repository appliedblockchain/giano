# Design

## Context

See proposal.md for the motivation.

- `classDeployer(network)` answers every "who is the canonical deployer" question in the deploy tooling. It returns
  the rehearsal stand-in, else the self-hosted deployer, else `DEPLOYERS[network]`.
- The self-hosted deployer is module state in `deploy/config.ts`. Only `deploy:cli core --self-hosted` sets it
  (`activateSelfHosted`), so it lives for that one process.
- Every later operation is a new process: `deploy/operations.ts` (provision, sponsorship, doctor, timelock, handoff),
  a new `deploy:cli` run (core, upgrade), and `scripts/doctor.ts`, which `operations.ts` starts as a child process.
  Each of these reads the chain's deployment record (`readRecord`, the same directory `core` wrote to, or
  `--record-dir`).
- The gates that stop a self-hosted mainnet today all go through `classDeployer`:
  - `operations.ts`, before provision and sponsorship;
  - `deployerContext` in `cli.ts`, for every signing command but `core`;
  - `upgradeDeviation` in `plan.ts`;
  - `reportPlacement` in `doctor.ts`.

## Goals / Non-Goals

**Goals:**

- One source of truth for "this chain is self-hosted", written by the tooling, so no later command needs a flag or an
  extra setting.
- No new gate logic. Each existing gate keeps working, and only the deployer it compares with changes.

**Non-Goals:**

- The guided wizard (`contracts:deploy`). It is the path for Giano's canonical deployments. A self-hosted operator
  uses `core --self-hosted`.
- `testing`, `test-token`, `private-test-token` and `p256`. They do not read the marker, so their canonical-deployer
  rules stay as they are.
- The published address registry. A self-hosted record is the operator's own, and Giano's committed records never
  carry the marker.
- Setting `DEPLOYERS.mainnet`. That is the key ceremony's job.

## Decisions

### The marker lives in the deployment record

`core --self-hosted` writes `selfHosted: true`, and the record's `deployer` is the signing key.

Alternatives considered:

- **A `--self-hosted` flag on every command.** This repeats state the record already implies, an operator can forget
  it, and `doctor` runs as a child of `operations.ts` and in jobs where nobody passes flags.
- **A field in the chain profile** (`deployer: 0x…`). An operator could set it before any deployment, and it could
  disagree with what was actually deployed. The record states what happened, and `timelock` and `handoff` already
  read the contracts from it.

The record's existing `deployer` field names the key. The marker only says that this deployer stands in for the
class's canonical deployer. So there is no second address that could disagree.

### Activation reuses `activateSelfHosted`

A helper in `records.ts` reads a record. When the marker is set, it calls `activateSelfHosted(record.deployer)`, which
already refuses a Giano canonical deployer and a rehearsal. A marked record with no deployer is a corrupt record, and
the helper refuses it. Each process calls the helper once, right after it reads the record and before any address is
derived:

- `operations.ts`: after the rehearsal check, before `planCore`. Errors become an `OperatorError`, so the operator
  sees the reason.
- `cli.ts` `deployerContext`: for `core` and `upgrade` only. With `--self-hosted`, the flag path runs as today, and
  then checks the record (next decision).
- `doctor.ts`: in `doctorChain`, after the rehearsal check in `connect`.

### `core --self-hosted` refuses a record another deployer wrote

If the record names a deployer and it is not the signing key, the run refuses before planning. Otherwise the run sets
`deployer` to the key and `selfHosted: true`. It does this even when every contract was already in place, so a rerun
upgrades a record written before this change.

Without this check, a self-hosted run on, for example, Giano's committed Base Sepolia record would mark a record whose
contracts belong to the Giano testnet deployer. Today that run only adds deviations on a testnet and is refused on a
mainnet, so the refusal removes no working path.

A record that names no deployer is not always empty. A verify-only `core` run (no key, as the Helm deployer Job runs
it) records the contracts it finds and leaves `deployer` null. So the run also refuses a record with no deployer that
lists a contract or upgrade target away from the signer's CREATE3 address for its label, unless the address is the
profile's override for that contract. A record the signer's own verify-only run wrote, with every contract at the
signer's addresses, is still accepted.

### `core` without the flag signs only with the recorded deployer

On a marked record, `core` without `--self-hosted` refuses, before planning, a signing key that is not the recorded
deployer. Otherwise a run that deploys a missing contract would write that key as the record's `deployer` and keep
the marker, and every later run would take it as the chain's deployer. Without a key, `core` still verifies.

### `upgrade` keeps its rule, with a self-hosted message

`upgradeDeviation` already refuses, on a mainnet, any signer that is not `classDeployer`. With the marker active, that
is the recorded deployer, so the operator's own key passes and every other key is refused. In self-hosted mode the
refusal message names the recorded deployer, not the 1Password canonical key.

### The `--self-hosted` refusal for other commands

The flag stays a `core` flag, so its meaning stays "this key becomes the chain's deployer". The refusal text changes to
say that the other commands read the deployer from the record.

## Risks / Trade-offs

- [A hand-edited record could add the marker] → The marker can never name a Giano canonical deployer, and it changes
  only which addresses count as expected. It grants no on-chain authority: an upgrade still needs `UPGRADER_ROLE`,
  and provisioning still needs the role holders' keys. Records for non-local chains are committed and reviewed.
- [Self-hosted mode answers for both non-local classes in that process] → A process serves one chain, and
  `classDeployer` already behaves this way for `core --self-hosted`. A doctor run without a profile prints
  information lines for both classes, and those do not fail.
- [Operators on 9.4.x records have no marker] → The README tells them to rerun `core --self-hosted` once with the same
  key. The rerun deploys nothing.

## Migration Plan

- Release as a minor version of `@appliedblockchain/giano-contracts`. The new field is optional, so earlier records
  load unchanged.
- Self-hosted installs rerun `core --self-hosted` once (or the deployer image with `SELF_HOSTED=true`), then use
  provision, sponsorship, upgrade and doctor as usual.
- To roll back, use the previous release. It ignores the field.
