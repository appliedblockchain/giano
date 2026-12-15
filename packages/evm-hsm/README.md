# @appliedblockchain/giano-evm-hsm

A private copy of Applied Blockchain's `evm-hsm` packages: sign EVM digests and transactions with a secp256k1 key
held in AWS KMS. wallet-api uses it for the sponsorship signer (G8, OpenSpec change `hsm-signing-keys`). G60 plans
to use it for the bundler's executor keys.

The package is `"private": true` and in the changeset `ignore` list. It is never versioned or published.

## Source

- Repository: `appliedblockchain/toolbox`, directory `packages/evm-hsm`
- Commit: `fab4586f55b309a23d59683f58167f340850085d` (2026-12-02)
- Version: 2.0.2 of `@appliedblockchain/evm-hsm-core`, `-aws`, `-viem` and `-mock`

| Subpath | Upstream package | Files |
|---|---|---|
| `./core` | `@appliedblockchain/evm-hsm-core` | `src/core/*` (`HsmSigner`, DER parsing, low-S, recovery bit) |
| `./aws` | `@appliedblockchain/evm-hsm-aws` | `src/aws/index.ts` (`AwsKmsKeyProvider`, `createAwsKmsSigner`) |
| `./aws/viem` | `@appliedblockchain/evm-hsm-aws/viem` | `src/aws/viem.ts` (`createAwsKmsViemAccount`) |
| `./viem` | `@appliedblockchain/evm-hsm-viem` | `src/viem/index.ts` (`toViemAccount`) |
| `./mock` | `@appliedblockchain/evm-hsm-mock` | `src/mock/index.ts` (`MockKeyProvider`, an in-memory key for tests) |
| `./mock/viem` | `@appliedblockchain/evm-hsm-mock/viem` | `src/mock/viem.ts` (`createMockViemAccount`) |

## Changes from upstream

Only what Giano's tooling needs:

- Giano's Biome formatting (tabs, double quotes).
- Imports: `./x.ts` became `./x.js`, and the imports between the upstream packages became relative paths
  (`@appliedblockchain/evm-hsm-core` became `../core/index.js`).
- The ethers adapters (`@appliedblockchain/evm-hsm-ethers`, `aws/src/ethers.ts`, `mock/src/ethers.ts`) are left out,
  with the test cases that exercised them. The AWS test builds its fixture key with `@noble/curves` instead of
  ethers' `SigningKey`.
- `src/core/crypto.test.ts`: a guard replaces three non-null assertions (`point!`), which Giano's Biome forbids.
- One build for the whole package (tsdown, ESM only), not one per upstream package.

## Replacement plan

The published `@appliedblockchain/evm-hsm-*` packages cannot be installed yet (HTTP 403 from GitHub Packages, an
access problem that DevOps is fixing). When they install, a follow-up change replaces this package: add the published
packages, at exact versions, to each service that uses this package, change the imports
(`@appliedblockchain/giano-evm-hsm/aws` becomes `@appliedblockchain/evm-hsm-aws`, and so on), and delete
`packages/evm-hsm`. No service logic changes.

Until then, do not change the code here except to take a newer upstream commit. Record that commit and version above.
