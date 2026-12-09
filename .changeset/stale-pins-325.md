---
"@appliedblockchain/giano-tx-describe": patch
"@appliedblockchain/giano-connector": patch
---

Dependency updates (#325).

- tx-describe: `@ethereum-sourcify/clear-signing` 0.4.0, and `@noble/hashes` 2.4.0, which is ESM-only, so the CommonJS build loads it through `require(esm)` (Node 20.19 or later).
- connector: the Giano connector's `connect` accepts wagmi 2.16's `withCapabilities` parameter and then returns each account with empty capabilities, as wagmi's injected connector does. Built and tested against wagmi 2.19.5; the `wagmi` peer range is unchanged.
