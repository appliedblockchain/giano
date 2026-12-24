# @appliedblockchain/giano-wallet-transport

## 9.9.0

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

### Minor Changes

- da6ac7b: Malformed requests are refused as invalid params (QA-1 bugs 1 and 2). An `eth_sendTransaction` whose `to` is not a 20-byte hex address or whose `data` is not hex, and a `signed_eth_call` without `to` or `data`, are refused with JSON-RPC -32602: by the connector before the popup opens, and by the wallet host before consent. They no longer reach a review screen that showed them as a temporary sponsorship outage. wallet-transport exports `invalidParamsReason` and `RPC_ERRORS.INVALID_PARAMS`. The kit's sponsorship pre-flight has a new `invalid` state for a transaction that cannot be encoded, kept apart from `unavailable` (an outage worth retrying).
- da6ac7b: `openWalletManagement()` no longer times out (QA-1 bug 7). The transport's 5-minute request timeout reported `REQUEST_TIMEOUT` for a management session that took longer, such as adding a device, while the change went through. `TransportClient.request` takes an optional `{ timeoutMs }`, where `null` sets no timeout; closing the popup still ends the request.
- da6ac7b: A passkey that is not an owner of the wallet on the session's chain is no longer refused silently (QA-1 bug 5). This happens to a passkey or member added while the wallet was not deployed on that chain. The wallet tells the user why on its own screen, and the application then gets EIP-1193 4100 with `data.reason: "not-an-owner-on-chain"` (`NOT_AN_OWNER_REASON`, exported by wallet-transport) instead of a generic -32603. The kit adds a `refusal` kind of pending request (params: `RefusalNotice`), which a wallet UI shows and closes with `approve()` or `reject()`. `toRpcError` also maps a passkey prompt cancelled under an ox wrapper to 4001.

  **A wallet UI must handle the new `refusal` kind.** A UI that branches on `pending.kind` with a chain of `if`s still compiles, and the refusal then falls through to its last branch: a signature screen, in the pattern `specs/INTEGRATION.md` used to show. Add a `refusal` branch that shows the reason with one close button, or switch over `pending.kind` exhaustively so a later kind fails to compile.

  The refusal also reaches the application when the user closes the wallet window instead of pressing Close, and when the request times out while the screen is up: the wallet announces the error to the application before it shows the screen (the reserved event `PENDING_ERROR_EVENT`, `giano:pending-error`, from `RequestContext.announceError`), and the application settles the request with it, EIP-1193 4100 with `data.reason: "not-an-owner-on-chain"`, in place of `POPUP_CLOSED` or `REQUEST_TIMEOUT`. A client that does not know the event ignores it.

## 9.1.0

## 9.0.1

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

## 7.0.0

### Minor Changes

- ce6e605: Require a connection before a dApp can read or use the wallet account. Before, any origin in `allowedDappOrigins` could open the popup and call `giano_restoreAccount`, `eth_accounts` or `eth_prepareUserOperation` with no consent screen. It got the user's address, and `eth_prepareUserOperation` made the paymaster issue a signed authorisation and reserve tenant balance until the reservation expired.

  The `giano-wallet-kit` host now keeps a connection grant for each dApp origin in the wallet origin's `localStorage`, under its own key, so two popups cannot overwrite each other's change. It records the grant when the user approves `eth_requestAccounts` and the provider returns an account. If the storage refuses that write, the connect answers `-32603` and grants nothing. `wallet_revokePermissions` from that origin removes the grant, and answers `-32603` if the storage refuses the write. The host checks the grant again after the silent restore and after consent, so a revoke from another popup also stops a request that is already waiting. An origin with no grant gets `[]` from `eth_accounts` and EIP-1193 `4100`, with `data: { reason: "not-connected" }`, from every method that uses the account: `eth_sendTransaction`, `personal_sign`, `eth_sign`, `eth_signTypedData_v4`, `eth_signUserOperation`, `signed_eth_call`, `eth_prepareUserOperation` and `eth_sendSignedUserOperation`. The host checks the grant before it restores the account, so a refused origin never receives an `accountsChanged` event. The host also relays `accountsChanged` only to an origin that holds a grant, so signing in from the management view no longer sends the address to an origin that never connected. The event that a first connect emits is no longer relayed; the dApp reads the accounts from the `eth_requestAccounts` result. The host refuses `giano_restoreAccount` from an application with `4200`.

  A dApp that already connected before this release has no grant yet. Its next account request gets `4100`, and it must call `eth_requestAccounts` again once. The `giano-connector` provider now treats that marked `4100` like `4900`: it drops its cached session and emits `accountsChanged` with `[]` and `disconnect`, so the dApp shows the user as disconnected instead of connected with every action failing. Any other `4100`, such as a refused self-call or an ended wallet session, refuses only that request and leaves the dApp connected. `giano-wallet-transport` exports the marker as `NOT_CONNECTED_REASON` and the check as `isNotConnectedError`.

## 6.0.1

## 6.0.0

### Major Changes

- 4c85f2e: Move to zod 4 (4.6.7). The exported zod schemas (`transportMessageSchema` and the message schemas in `giano-wallet-transport`; `chainDescriptorSchema`, `walletApiChainSchema`, `bundlerChainSchema` and the other chain schemas in `giano-contracts`) are now zod 4 types. A consumer that composes them with its own schemas, or names their types, must use zod 4. The parsed values do not change: `bundlerChainSchema` still fills the `bundler` section's defaults when the section is absent. This release fixes GHSA-mrhx-c7xc-m3w5 (high: zod below 4.6.6 can exhaust memory while validating oversized constrained collections), which no zod 3 release fixes. Consumers get the fix by installing this version.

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

- 42753c8: New popup transport package: versioned `{giano, id, type, payload}` envelope
  (handshake/ack with version+capability negotiation, rpc/rpc:response with EIP-1193 error
  codes, event, ready, close), zod validation in both directions, strict
  targetOrigin/event.origin/event.source discipline with first-validated-origin pinning on
  the wallet side, and a Safari-safe PopupManager (synchronous about:blank open, then
  navigate) with a typed POPUP_BLOCKED error and documented COOP caveat.
