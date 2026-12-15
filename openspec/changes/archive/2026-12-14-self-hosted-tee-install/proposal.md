# Proposal

## Why

Silent Data will run Giano inside its node's TDX confidential VM, as a self-hosted install (`GIANO_ENVIRONMENT=reference`, BR-19 to BR-27). Each Silent Data environment serves one chain and owns its Giano contracts, keys and domains. Four things in Giano stop that install today:

1. A `production` deployment refuses a local sponsorship key, and the `hsm` kind has no adapter wired in. Inside a measured VM the key is created and kept by the VM, as every other Silent Data key is.
2. `reference` has no console (`siweDomain: null`), so no platform admin can sign in and no tenant can ever be created. That conflicts with BR-22.
3. The bundler's user lookups read through the same RPC as submission. Submission needs the node itself; users must only read through Silent Data's public RPC.
4. `core` refuses a mainnet deploy from any key but the mainnet canonical deployer, which is not configured yet, and only the interactive wizard accepts another key. The VM deploys unattended.

## What Changes

- wallet-api: `GIANO_KEY_CUSTODY=tee` lets a `production` class accept `SPONSORSHIP_SIGNER_KIND=local`, on `GIANO_ENVIRONMENT=reference` only. Unset, nothing changes.
- wallet-api and the init step: `reference` reads `GIANO_CONSOLE_DOMAIN` and `GIANO_BOOTSTRAP_ADMINS`. Any other environment refuses them. Unset, `reference` behaves as before.
- Chain document: `bundler.lookupRpcUrl`, where `eth_getUserOperationReceipt` and `eth_getUserOperationByHash` read. Unset, they read where they read today.
- Deploy tooling: `core --self-hosted` (`SELF_HOSTED=true` in the deployer image) makes the signing key the chain's canonical deployer for the run.
- Docs: the self-hosted parts of `specs/INTEGRATION.md`, `deploy/docker-compose.reference.yml`, the key ceremony, the variable tables and the contracts runbook.

No default changes. Every existing deployment behaves as before without the new values.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `production-key-ceremony`: the production refusal of an in-process key has one exception, a TEE.
- `deployment-init`: `reference` may take its console from configuration.
- `contract-deployment`: a self-hosted install deploys from its own key.
- `restricted-chain-support`: user lookups may read through their own RPC.

## Impact

`services/wallet-api` (config, environments, init), `services/bundler` (config, registry), `packages/contracts` (`chains.ts`, deploy tooling, deployer entrypoint). `@appliedblockchain/giano-contracts` is published, so it gets a changeset. No contract, database schema, dependency or lockfile change.

Steps 1 and 4 relax two deliberate production rules. We ask Giano's reviewers to accept both before this merges.
