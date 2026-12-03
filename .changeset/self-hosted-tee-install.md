---
"@appliedblockchain/giano-contracts": minor
---

Self-hosted installs (openspec `self-hosted-tee-install`):

- The chain document's `bundler` section takes `lookupRpcUrl`. When set, giano-bundler reads `eth_getUserOperationReceipt` and `eth_getUserOperationByHash` through it, and keeps `rpcUrl` for estimation and submission. Unset, nothing changes.
- `deploy:cli core --self-hosted` (`SELF_HOSTED=true` in the deployer image) deploys from an install's own key for the one chain it serves. That key stands in for the class's canonical deployer for the run, so a mainnet deploy needs no wizard. Overrides and contracts recorded elsewhere are still refused on a mainnet. It refuses a Giano canonical deployer, a local chain, a rehearsal, and every command but `core`.
