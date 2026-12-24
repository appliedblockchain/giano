# @appliedblockchain/giano-tx-describe

## 9.9.0

## 9.8.0

## 9.7.0

## 9.6.0

## 9.5.0

## 9.4.1

## 9.4.0

### Patch Changes

- 6807abe: Consent screens show what is actually signed, from the security review.

  - `invalidParamsReason` refuses `personal_sign` and `eth_sign` unless the message is a string (`-32602`), and the provider's `toPersonalMessageBytes` throws on a non-string. A non-string message used to skip the hidden-character check and still be signed.
  - `eth_signUserOperation` consent carries the calls the operation makes, decoded from its `callData` (new `userOperationCalls` in self-calls), so the user sees each target, value and data before the passkey prompt. A user operation with more calls than a `wallet_sendCalls` batch takes (`MAX_BATCH_CALLS`) is refused (`-32602`) before consent.
  - New `describeTypedData` export: shows only what the EIP-712 signature covers: the declarations of the types the domain and the message reach (so one value under two field types looks different), and their fields (unused types and keys outside `types` are dropped), escapes hidden or reordering characters, and flags Permit-like payloads. It takes the default domain fields from viem's `getTypesForEIP712Domain`, the signer's own rule, and throws (unrenderable) on a value its type cannot encode as shown, such as an object in a `string` field. `HIDDEN_CHARACTER` is now exported.
  - tx-describe refuses calldata whose static arguments are not canonically ABI-encoded (`decode-failed`), so a bool, address, int or bytesN word cannot display a different value than a strict contract acts on. The check gives up and refuses once offsets revisit the same data more than a canonical encoding can, counting offsets that point past the calldata, so crafted calldata cannot hang the consent screen.
  - tx-describe suppresses the native Value row only when a rendered amount field shows the same value. A mapping that lists `@.value` without rendering it as an amount no longer hides the ETH being sent.

## 9.3.0

## 9.2.0

## 9.1.0

## 9.0.1

### Patch Changes

- c3b7fba: Dependency updates (#325).

  - tx-describe: `@ethereum-sourcify/clear-signing` 0.4.1, and `@noble/hashes` 2.4.0, which is ESM-only, so the CommonJS build loads it through `require(esm)` (Node 20.19 or later).
  - connector: the Giano connector's `connect` accepts wagmi 2.16's `withCapabilities` parameter and then returns each account with empty capabilities, as wagmi's injected connector does. Built and tested against wagmi 2.19.5; the `wagmi` peer range is unchanged.
  - wallet-core: `ox` 1.9.1, whose signatures carry `r` and `s` as 32-byte hex strings; the passkey signature encoding converts them, so the encoded `WebAuthnAuth` is unchanged. `uuid` 14.0.3. Both are ESM-only, so wallet-core's CommonJS build, and wallet-kit's, which loads it, now load them through `require(esm)`: CommonJS consumers need Node 20.19 or later, or 22.12 or later, or a bundler. The ESM builds are unaffected.

## 9.0.0

## 8.0.0

## 7.2.2

## 7.2.1

## 7.2.0

## 7.1.0

### Patch Changes

- 072c3a9: Remove every non-null assertion (`!`) and explicit `any`. Biome now rejects both. No exported API or type changes, and valid input behaves as before. Changes for invalid input:
  - `createGianoProvider` throws the real configuration error (`Unknown chain: N`, `No bundler for chain N`, …) when it cannot select `initialChainId`. Before, the error was an unhandled promise rejection, and the provider returned `gianoClient: undefined`.
  - Where a missing value used to cause a `TypeError`, the code now throws an error that names the missing value. For example, the provider throws `GianoError("Giano not connected: …")` when it has no chain state.

## 7.0.1

### Patch Changes

- 2c4283a: Keep three string helpers linear on long input (CodeQL js/polynomial-redos). `isBlockRangeError` searches each sentence for "limited to a" and then "range" without a regex, `formatUnits` trims trailing zeros without a regex, and `toBase64Url` removes at most two padding characters. The results for real input are unchanged.

  `formatUnits` now throws unless `decimals` is an integer from 0 to 255 (an ERC-20 `uint8`), and `describeTransaction` treats a token whose resolver returns an invalid `decimals` value as unresolved. An invalid `nativeCurrency.decimals` makes `describeTransaction` return `unknown` with reason `decode-failed`; it still never throws.

## 7.0.0

## 6.0.1

## 6.0.0

### Patch Changes

- 4c85f2e: Move to zod 4 (4.6.7), which fixes GHSA-mrhx-c7xc-m3w5 (high: zod below 4.6.6 can exhaust memory while validating oversized constrained collections). The public types do not include zod, and `validateMapping` keeps its custom messages. zod's default messages for other issues now use zod 4's wording.

## 5.0.0

### Patch Changes

- 00f0c39: Runtime dependencies are now pinned to exact versions (ABIP-7): `zod@3.24.4` in contracts,
  `@noble/hashes@1.8.0` in tx-describe, `ox@0.7.1` and `uuid@11.1.1` in wallet-core, and `ulid@3.0.2`
  in wallet-transport. These are the versions every release already shipped and tested with. A project
  that wants a different version can choose it with its own package manager's overrides. Peer
  dependencies (`viem`, `react`, `wagmi`, `@rainbow-me/rainbowkit`) keep their semver ranges, so
  integrators still choose those versions themselves.

## 4.0.0

### Patch Changes

- 01b008f: Source linted and formatted with Biome (its default configuration) instead of ESLint. No change to
  any export or its behaviour: event listeners are still called the same way, now from callbacks that
  return nothing.
- 762221a: Built with tsdown instead of tsup (which is no longer maintained). Declarations are generated from
  source by oxc (`isolatedDeclarations`) rather than by the TypeScript compiler, so exported functions
  and constants now carry explicit types. Same entry points, file names and runtime exports; every
  export's type is equivalent to before (checked by mutual assignability, and member by member for
  classes), and the declarations compile with TypeScript 5.0.4 through 7.0.

  - `giano-wallet-core`: `createGianoProvider(...).gianoClient` is typed as viem's `PublicClient`.
    The previous declaration printed an expansion of it that viem's `PublicClient` did not accept, so
    passing it to anything typed `PublicClient` failed to compile. It also exports the
    `ReplaySafeTypedData` type that `toReplaySafeTypedData` returns.
  - Bundles keep their JSDoc comments, and `giano-paymaster-sdk`'s library bundle no longer shares a
    chunk with its CLI.

- bb23680: Built and typechecked with TypeScript 7 only. No API changes. Consumers need TypeScript 5.0.4 or later, as before.

  - `giano-wallet-core`'s declarations no longer import viem internals by relative path
    (`../../types/misc.js` and three more), which failed to resolve in a consuming project with
    `skipLibCheck` off. The inferred `createGianoProvider` return type is printed in a different
    member order; the type is the same.
  - Classes with constructor parameter properties (the SDK error classes, `TransportRpcError` and
    friends) now declare those fields in the emitted JavaScript, as `tsc` does for an ES2022 target.
    Each field is assigned in the same constructor, so instances are unchanged.
  - Declaration bundles list type-only exports in a separate `export type { … }` clause.

## 3.1.1

## 3.1.0

## 3.0.0

### Minor Changes

- fcd51ea: Human-readable transaction descriptions on the consent screen.

  - New package `@appliedblockchain/giano-tx-describe`: turns a transaction request plus a set of
    ERC-7730 clear-signing mappings into an intent sentence and labelled fields, or an explicit
    `unknown` result carrying the raw data. Ships generic ERC-20 / ERC-721 mappings (flagged as
    generic), describes native transfers without a mapping, validates descriptors with per-path
    issues, and depends on nothing else in Giano.
  - `wallet-kit`: every `WalletRuntime` gains `describeTransaction(tx)`, which fetches and caches the
    tenant's mappings from wallet-api (`GET /v1/tx-mappings`), resolves ERC-20 symbol and decimals
    from the chain, and never rejects. `WalletChainConfig` gains an optional `nativeCurrency`
    (default ETH, 18 decimals) so amounts are named in the chain's own currency.
  - `contracts`: the shared chain descriptor schema gains the optional `nativeCurrency` field.
