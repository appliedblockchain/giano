# @appliedblockchain/giano-connector

## 9.1.0

### Patch Changes

- @appliedblockchain/giano-wallet-transport@9.1.0

## 9.0.1

### Patch Changes

- c3b7fba: Dependency updates (#325).

  - tx-describe: `@ethereum-sourcify/clear-signing` 0.4.1, and `@noble/hashes` 2.4.0, which is ESM-only, so the CommonJS build loads it through `require(esm)` (Node 20.19 or later).
  - connector: the Giano connector's `connect` accepts wagmi 2.16's `withCapabilities` parameter and then returns each account with empty capabilities, as wagmi's injected connector does. Built and tested against wagmi 2.19.5; the `wagmi` peer range is unchanged.
  - wallet-core: `ox` 1.9.1, whose signatures carry `r` and `s` as 32-byte hex strings; the passkey signature encoding converts them, so the encoded `WebAuthnAuth` is unchanged. `uuid` 14.0.3. Both are ESM-only, so wallet-core's CommonJS build, and wallet-kit's, which loads it, now load them through `require(esm)`: CommonJS consumers need Node 20.19 or later, or 22.12 or later, or a bundler. The ESM builds are unaffected.
  - @appliedblockchain/giano-wallet-transport@9.0.1

## 9.0.0

### Patch Changes

- @appliedblockchain/giano-wallet-transport@9.0.0

## 8.0.0

### Minor Changes

- 43a5b7a: Member invites, security level 1 for adding a passkey (PS-3), for tenants a platform admin opts in.

  - **connector:** `provider.inviteMember({ label })` (or the `giano_inviteMember` request) asks the wallet's signed-in admin to invite a member and resolves with `{ inviteUrl, expiresAt }`, the link the application sends the member. It rejects with 4200 (`data.reason: "invites-not-enabled"`) when the tenant does not allow invites, and with -32602 for a label that is not 1 to 120 characters of text without control or formatting characters.
  - **wallet-kit:** the host turns `giano_inviteMember` into an `invite` consent request. The management controller lists the admin's `pendingInvites` and adds `createInvite`, `startApproveInvite`, `cancelInvite` and `joinFromInvite`, with the `invite` and `join` flows. New helpers: `inviteUrl`, `inviteTokenFromUrl`, `INVITE_APPROVAL_WARNING` and `INVITES_NOT_ENABLED_REASON`. The join flow waits for approval, and marks the device once approved, only on the device that set up the passkey (recorded by the token's hash); elsewhere a used link is an error (`invite-already-used`). Approval reads the invite again before anything is signed, and a wallet must render the new `invite` `preparing` step. Release a wallet origin with the invite and join screens together with this version: without them, `inviteMember` waits on a blank consent screen.
  - **wallet-core:** the management API adds `openInvite`, `listInvites` and `inviteStatus`. `claimPendingAddition` and `fillPendingAddition` also take `{ inviteToken }`, and `depositPasskeyIntoPendingAddition` takes `inviteToken` in place of `claimCode`. `me()` reports the tenant's `memberInvites` switch.

### Patch Changes

- @appliedblockchain/giano-wallet-transport@8.0.0

## 7.2.2

### Patch Changes

- @appliedblockchain/giano-wallet-transport@7.2.2

## 7.2.1

### Patch Changes

- @appliedblockchain/giano-wallet-transport@7.2.1

## 7.2.0

### Patch Changes

- @appliedblockchain/giano-wallet-transport@7.2.0

## 7.1.0

### Patch Changes

- 072c3a9: Remove every non-null assertion (`!`) and explicit `any`. Biome now rejects both. No exported API or type changes, and valid input behaves as before. Changes for invalid input:
  - `createGianoProvider` throws the real configuration error (`Unknown chain: N`, `No bundler for chain N`, …) when it cannot select `initialChainId`. Before, the error was an unhandled promise rejection, and the provider returned `gianoClient: undefined`.
  - Where a missing value used to cause a `TypeError`, the code now throws an error that names the missing value. For example, the provider throws `GianoError("Giano not connected: …")` when it has no chain state.
- Updated dependencies [072c3a9]
  - @appliedblockchain/giano-wallet-transport@7.1.0

## 7.0.1

### Patch Changes

- @appliedblockchain/giano-wallet-transport@7.0.1

## 7.0.0

### Minor Changes

- ce6e605: Require a connection before a dApp can read or use the wallet account. Before, any origin in `allowedDappOrigins` could open the popup and call `giano_restoreAccount`, `eth_accounts` or `eth_prepareUserOperation` with no consent screen. It got the user's address, and `eth_prepareUserOperation` made the paymaster issue a signed authorisation and reserve tenant balance until the reservation expired.

  The `giano-wallet-kit` host now keeps a connection grant for each dApp origin in the wallet origin's `localStorage`, under its own key, so two popups cannot overwrite each other's change. It records the grant when the user approves `eth_requestAccounts` and the provider returns an account. If the storage refuses that write, the connect answers `-32603` and grants nothing. `wallet_revokePermissions` from that origin removes the grant, and answers `-32603` if the storage refuses the write. The host checks the grant again after the silent restore and after consent, so a revoke from another popup also stops a request that is already waiting. An origin with no grant gets `[]` from `eth_accounts` and EIP-1193 `4100`, with `data: { reason: "not-connected" }`, from every method that uses the account: `eth_sendTransaction`, `personal_sign`, `eth_sign`, `eth_signTypedData_v4`, `eth_signUserOperation`, `signed_eth_call`, `eth_prepareUserOperation` and `eth_sendSignedUserOperation`. The host checks the grant before it restores the account, so a refused origin never receives an `accountsChanged` event. The host also relays `accountsChanged` only to an origin that holds a grant, so signing in from the management view no longer sends the address to an origin that never connected. The event that a first connect emits is no longer relayed; the dApp reads the accounts from the `eth_requestAccounts` result. The host refuses `giano_restoreAccount` from an application with `4200`.

  A dApp that already connected before this release has no grant yet. Its next account request gets `4100`, and it must call `eth_requestAccounts` again once. The `giano-connector` provider now treats that marked `4100` like `4900`: it drops its cached session and emits `accountsChanged` with `[]` and `disconnect`, so the dApp shows the user as disconnected instead of connected with every action failing. Any other `4100`, such as a refused self-call or an ended wallet session, refuses only that request and leaves the dApp connected. `giano-wallet-transport` exports the marker as `NOT_CONNECTED_REASON` and the check as `isNotConnectedError`.

### Patch Changes

- Updated dependencies [ce6e605]
  - @appliedblockchain/giano-wallet-transport@7.0.0

## 6.0.1

### Patch Changes

- @appliedblockchain/giano-wallet-transport@6.0.1

## 6.0.0

### Patch Changes

- Updated dependencies [4c85f2e]
  - @appliedblockchain/giano-wallet-transport@6.0.0

## 5.0.0

### Patch Changes

- Updated dependencies [00f0c39]
  - @appliedblockchain/giano-wallet-transport@5.0.0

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

- Updated dependencies [01b008f]
- Updated dependencies [762221a]
- Updated dependencies [bb23680]
  - @appliedblockchain/giano-wallet-transport@4.0.0

## 3.1.1

### Patch Changes

- @appliedblockchain/giano-wallet-transport@3.1.1

## 3.1.0

### Patch Changes

- @appliedblockchain/giano-wallet-transport@3.1.0

## 3.0.0

### Major Changes

- 42753c8: 1.0.0 — the connector becomes the thin Giano SDK. The default entry point now exposes
  `createGianoWalletProvider({ walletUrl, chain, transport })`: reads answered dApp-side,
  wallet actions via the popup transport to a deployed Giano wallet origin, receipts via
  the wallet-api public endpoint, session cached in localStorage. `createGianoConnector`
  (wagmi) and `giano` (RainbowKit) work unchanged on top. The 0.x embedded surface is
  **removed**: the `./embedded`, `./web` and `./node` subpaths are gone and the package no
  longer depends on `giano-wallet-core`, so no WebAuthn/credential/bundler code is reachable
  from a dApp bundle at all. Migration notes are in the package README.

### Minor Changes

- 42753c8: First versions published to GitHub Packages.

  - contracts: committed `generated.ts` ABIs and `addresses.ts` per-chain address registry
    (`gianoAddresses`, `getGianoDeployment`, `ENTRYPOINT_V09_ADDRESS`); typechain-types dropped from
    the published surface; publish needs no solc or submodules.
  - connector: viem/wagmi/RainbowKit become peer dependencies (wagmi + RainbowKit optional); proper
    `exports` map with types for `.`, `./web` and `./node`; `/node` entry no longer imports
    RainbowKit; injectable `GianoLogger` replaces console noise.

- 42753c8: New `@appliedblockchain/giano-wallet-core` package: the EIP-1193 provider, passkey smart
  account (`toGianoSmartAccount`), deployment helpers and the `GianoProviderInjection` seam
  (including the wallet-api reference injection) now live here, extracted from the connector
  with no behavior change. The connector re-exports everything, so existing imports keep
  working. Fee estimation is now injectable (`estimateFeesPerGas`) and the inverted hardcoded
  gas defaults (priority 400 gwei > max 200 gwei) are fixed.

### Patch Changes

- b6a635f: Pin Giano siblings exactly in published tarballs. Inter-package dependencies move from `workspace:^`
  to `workspace:*`, which pnpm rewrites at pack time to the sibling's exact version rather than a
  caret range — so installing one of the six installs that release, not a resolution across two.
- 5b8b279: Verify paymaster sponsorship signatures using ECDSA recovery without inspecting or calling the signer during ERC-4337 validation. ERC-1271 sponsorship signers are no longer supported; existing contract signers must be replaced with ECDSA keys.

  Fix the raw prepare/sign/send user-operation flow across wallet popups, require consent for raw signing and authenticated reads, and preserve RainbowKit wallet metadata.

- Updated dependencies [42753c8]
  - @appliedblockchain/giano-wallet-transport@3.0.0
