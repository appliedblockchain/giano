# @appliedblockchain/giano-connector

## 9.9.0

### Minor Changes

- b8af665: An application can end the Giano session on its own sign-out, so the next person on a shared browser is asked to sign in.

  - **Connector:** `provider.signOut()` disconnects the application and ends the wallet session on this browser. It opens no popup, needs no user gesture and survives a redirect. It resolves with `{ ended }`, false when the end of the session could not be confirmed. `disconnect()` keeps the wallet session, as before. Applications that share the wallet share the session, so it ends for all of them.
  - **Wallet kit:** the host answers `giano_getSignOutHandle` to a connected application, with a value that can end the current session and do nothing else. Before a connect, it checks a stored session with wallet-api also without `accountSelection`, so a session that has ended is no longer offered.
  - **Wallet core:** `WalletApiInjection` has `getSignOutHandle()`.

  Deploy wallet-api and the wallet first. With an older one, `signOut()` disconnects the application and resolves with `ended: false`.

### Patch Changes

- @appliedblockchain/giano-wallet-transport@9.9.0

## 9.8.0

### Minor Changes

- 96918b2: An application can guide its user to the right account on connect, and a new user can create their own account where someone else is signed in.

  - **Connector:** `createGianoWalletProvider` takes `loginHint`, the wallet address the application expects, and `prompt`, `"create"` or `"select_account"`. Each is a value or a function read at each connect, and can be given with one request in its params. An invalid value is left out with a console warning, and the connect continues. They guide the user and decide nothing: check the returned address.
  - **Wallet kit:** the host option `accountSelection` (also on `WalletHostProvider`), off by default, honours them. A wallet that enables it must render the new `connect.selection`, `approveNewAccount` and the request kind `account-mismatch`, which tells the user, before the application hears back, that the account is not the expected one.
  - **Wallet core:** `connectChoice: "new"`, given with a connect, creates a new account also when a session is open. Before, the session won. The new account's session replaces it once its passkey is registered.
  - **Wallet transport:** exports `loginHintOf` and `connectPromptOf`, the checks both sides share, and the type `ConnectPrompt`.

- 2cfbb65: An application can name a new passkey after its user, and no new passkey is named after a wallet address.

  - **Connector:** `createGianoWalletProvider` takes `passkeyUserName`, a string or a function read at each connect, such as the user's email. A passkey the connect creates is named `<brand> · <name>` in the user's password manager. An invalid name (not 1 to 120 characters, or with control, formatting or line separator characters) is left out with a console warning, and the connect continues.
  - **Wallet kit:** the host option `appPasskeyNames` (also on `WalletHostProvider`), off by default, accepts that name. A wallet that enables it must show the new `connect.newPasskeyName` on its connect screen.
  - **Wallet kit:** `passkeyName(brand, name?)` takes the user's name where it took a wallet address. An address now gives the brand alone. A first passkey is no longer renamed after its wallet's address, a passkey added from Manage or by a claim is named after the brand alone, and one created from a member invite is named `<brand> · <invite label>`. Existing passkeys keep their names.
  - **Wallet core:** the provider's `request` takes `{ passkeyName }` as a second argument for `eth_requestAccounts`, for a wallet to name the passkey of that one connect. A name in the params is ignored. The `userName` function of `depositPasskeyIntoPendingAddition` also receives the invite's label.
  - **Wallet transport:** exports `displayNameOf`, the check that invite labels and passkey names share.

- a2d7e09: An application can take its admin straight to the members waiting for approval.

  - **Connector:** `reviewPendingMembers()` opens only the pending members (`giano_reviewPendingMembers`). It takes nothing and resolves with nothing, like `openWalletManagement()`. It rejects with `4200` when the wallet has no such screen.
  - **Wallet kit:** the host option `pendingMembers` (also on `WalletHostProvider`), off by default, serves that request. A wallet that enables it must render the new request kind `pending-members`. The management state has `pendingInvitesKnown`, false when the invites could not be read.

  `openWalletManagement()` now behaves like the new request:

  - Closing the wallet window rejects with the code `4001`, instead of `"POPUP_CLOSED"`.
  - Calling it again while it is open brings the window to the front instead of closing it.
  - `provider.request({ method: "giano_openWalletManagement" })` no longer closes the wallet after five minutes.

### Patch Changes

- Updated dependencies [96918b2]
- Updated dependencies [2cfbb65]
  - @appliedblockchain/giano-wallet-transport@9.8.0

## 9.7.0

### Patch Changes

- @appliedblockchain/giano-wallet-transport@9.7.0

## 9.6.0

### Patch Changes

- @appliedblockchain/giano-wallet-transport@9.6.0

## 9.5.0

### Patch Changes

- @appliedblockchain/giano-wallet-transport@9.5.0

## 9.4.1

### Patch Changes

- @appliedblockchain/giano-wallet-transport@9.4.1

## 9.4.0

### Patch Changes

- Updated dependencies [6807abe]
  - @appliedblockchain/giano-wallet-transport@9.4.0

## 9.3.0

### Patch Changes

- @appliedblockchain/giano-wallet-transport@9.3.0

## 9.2.0

### Minor Changes

- de162ca: The provider answers the EIP-5792 methods, so viem's and wagmi's `sendCalls`, `getCallsStatus`, `waitForCallsStatus` and `getCapabilities` work against Giano unchanged.

  - `wallet_sendCalls` opens the wallet popup, like `eth_sendTransaction`, and closes it when the request settles. The user reviews every call on one screen and approves once. The answer is `{ id }`, where `id` is the user operation's hash. Needs a wallet origin on the same release: an older one answers "method not supported".
  - `wallet_getCallsStatus([id])` is answered without a popup, with one read of wallet-api's public receipt route: `100` while there is no receipt, `200` when the operation succeeded, `500` when it reverted. The single receipt carries the bundle transaction's hash, block and gas used, the operation's own logs, and a `status` taken from the operation's success, not from the bundle transaction. The answer's `chainId` is the batch's own chain, from the route, so a batch sent through another chain's provider is not relabelled; a wallet-api that does not report it gets the provider's chain. An id that is not a 32-byte hash is refused with `5730`; a failed read is an error (`-32603`), never "pending".
  - `wallet_getCapabilities` is answered without a popup or a session: `{ atomic: { status: "supported" } }` under the provider's chain id, and nothing for any other chain.
  - `wallet_showCallsStatus` is refused with `4200`.
  - The wagmi connector reports `{ atomic: { status: "supported" } }` for each account when wagmi connects with `withCapabilities`. It reported `{}`.
  - New exports `GIANO_CAPABILITIES`, `GianoCallsStatus` and `GianoCallsReceipt`.

  None of these methods reaches the chain's RPC node any more: before, they fell through to the read path. See `specs/INTEGRATION.md`, "Batches: several calls, one approval", for the batch limit (10 calls), the refusal codes, the `paymasterService` refusal and what to review in the sponsorship settings.

### Patch Changes

- da6ac7b: Malformed requests are refused as invalid params (QA-1 bugs 1 and 2). An `eth_sendTransaction` whose `to` is not a 20-byte hex address or whose `data` is not hex, and a `signed_eth_call` without `to` or `data`, are refused with JSON-RPC -32602: by the connector before the popup opens, and by the wallet host before consent. They no longer reach a review screen that showed them as a temporary sponsorship outage. wallet-transport exports `invalidParamsReason` and `RPC_ERRORS.INVALID_PARAMS`. The kit's sponsorship pre-flight has a new `invalid` state for a transaction that cannot be encoded, kept apart from `unavailable` (an outage worth retrying).
- da6ac7b: `openWalletManagement()` no longer times out (QA-1 bug 7). The transport's 5-minute request timeout reported `REQUEST_TIMEOUT` for a management session that took longer, such as adding a device, while the change went through. `TransportClient.request` takes an optional `{ timeoutMs }`, where `null` sets no timeout; closing the popup still ends the request.
- Updated dependencies [da6ac7b]
- Updated dependencies [da6ac7b]
- Updated dependencies [da6ac7b]
  - @appliedblockchain/giano-wallet-transport@9.2.0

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
