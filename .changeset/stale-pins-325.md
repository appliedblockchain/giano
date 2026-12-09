---
"@appliedblockchain/giano-tx-describe": patch
---

Dependency updates (#325): `@ethereum-sourcify/clear-signing` 0.4.0 and `@noble/hashes` 2.4.0, which is ESM-only, so the CommonJS build loads it through `require(esm)` (Node 20.19 or later).
