---
"@appliedblockchain/giano-tx-describe": patch
"@appliedblockchain/giano-connector": patch
"@appliedblockchain/giano-wallet-core": patch
---

Dependency updates (#325).

- tx-describe: `@ethereum-sourcify/clear-signing` 0.4.1, and `@noble/hashes` 2.4.0, which is ESM-only, so the CommonJS build loads it through `require(esm)` (Node 20.19 or later).
- connector: the Giano connector's `connect` accepts wagmi 2.16's `withCapabilities` parameter and then returns each account with empty capabilities, as wagmi's injected connector does. Built and tested against wagmi 2.19.5; the `wagmi` peer range is unchanged.
- wallet-core: `ox` 1.9.1, whose signatures carry `r` and `s` as 32-byte hex strings; the passkey signature encoding converts them, so the encoded `WebAuthnAuth` is unchanged. `uuid` 14.0.3. Both are ESM-only, so wallet-core's CommonJS build, and wallet-kit's, which loads it, now load them through `require(esm)`: CommonJS consumers need Node 20.19 or later, or 22.12 or later, or a bundler. The ESM builds are unaffected.
