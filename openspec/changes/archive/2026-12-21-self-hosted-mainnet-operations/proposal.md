# Proposal

## Why

`deploy:cli core --self-hosted` deploys Giano on a mainnet from an operator's own key, but only that one `core` run
knows the key is the chain's deployer. After it, `contracts:provision` and `contracts:sponsorship` stop at "the mainnet
canonical deployer is not configured", `deploy:cli upgrade` refuses the operator's key, and `doctor` would fail every
self-hosted address as an undeclared deviation once `DEPLOYERS.mainnet` is set. So a self-hosted mainnet install cannot
provision, enable sponsorship or upgrade. Portafino found this while preparing its production install (G62), and needs
the upgrade path before go-live.

## What Changes

- `core --self-hosted` writes a self-hosted marker in the chain's deployment record (`selfHosted: true`), with the
  signing key as the record's `deployer`. It refuses a record that another deployer wrote.
- A run that reads a record with the marker treats the recorded deployer as the chain's canonical deployer, with the
  same rules as `core --self-hosted`: refused for a Giano canonical deployer and during a rehearsal. This applies to
  `contracts:provision`, `contracts:sponsorship`, `deploy:cli core` (reruns and verify-only runs, with or without the
  flag), `deploy:cli upgrade` and `doctor`. None of them depends on `DEPLOYERS.mainnet` any more for that chain.
- `deploy:cli upgrade` on a self-hosted mainnet signs with the recorded deployer's key. Another key is still refused.
- `doctor` checks the self-hosted addresses as the chain's deterministic addresses, not as deviations.
- Unchanged: every mainnet provisioning rule (separate role holders, no grant-all, the signer by address, a withdrawal
  address per tenant, the minimum unstake delay, the typed confirmation, the refusal after the hand-off), and the
  deviation gate for overrides and contracts recorded elsewhere.
- `--self-hosted` stays a `core` flag. Its refusal message for other commands now says they read the deployer from the
  record.
- A record written by `core --self-hosted` before this change has no marker. A rerun of `core --self-hosted` with the
  same key adds it and deploys nothing.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `contract-deployment`: the self-hosted requirements extend from the `core` run to every later operation on the chain
  through a marker in the deployment record. A new requirement defines the marker.

## Impact

- Code: `packages/contracts/deploy/` (`records.ts`, `cli.ts`, `operations.ts`, `preflight.ts`, `plan.ts` message only)
  and `packages/contracts/scripts/doctor.ts`, with tests.
- Docs: `deploy/contracts/README.md`, `specs/INTEGRATION.md`, the `cli.ts` header and the deployer image's entrypoint
  comment.
- Release: a minor changeset for `@appliedblockchain/giano-contracts`. The record format gains one optional field, so
  records written earlier still load.
- Door: one-way in practice, because it changes what the deploy tooling accepts on a mainnet. It needs a human
  reviewer.
- Not affected: Giano's own canonical chains. Their records never carry the marker, and the marker cannot name a Giano
  canonical deployer.
