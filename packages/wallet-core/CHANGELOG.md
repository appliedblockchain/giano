# @appliedblockchain/giano-wallet-core

## 9.9.0

### Minor Changes

- b8af665: An application can end the Giano session on its own sign-out, so the next person on a shared browser is asked to sign in.

  - **Connector:** `provider.signOut()` disconnects the application and ends the wallet session on this browser. It opens no popup, needs no user gesture and survives a redirect. It resolves with `{ ended }`, false when the end of the session could not be confirmed. `disconnect()` keeps the wallet session, as before. Applications that share the wallet share the session, so it ends for all of them.
  - **Wallet kit:** the host answers `giano_getSignOutHandle` to a connected application, with a value that can end the current session and do nothing else. Before a connect, it checks a stored session with wallet-api also without `accountSelection`, so a session that has ended is no longer offered.
  - **Wallet core:** `WalletApiInjection` has `getSignOutHandle()`.

  Deploy wallet-api and the wallet first. With an older one, `signOut()` disconnects the application and resolves with `ended: false`.

### Patch Changes

- @appliedblockchain/giano-contracts@9.9.0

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

- 0da0aba: A tenant can skip the fingerprint check on member invites. It stays on unless a Giano platform admin turns it off.

  - **Wallet kit:** the review of a member (`invite`, step `confirm`) and the member's waiting step (`join`, step `waiting`) have `fingerprintCheck`. When it is false, do not show the fingerprint. The review's `warning` is then `INVITE_APPROVAL_WARNING_NO_FINGERPRINT`, which still says that approving gives full control. Adding a device in real time keeps its comparison.
  - **Wallet core:** `TenantCapabilities.memberInvites` has an optional `fingerprintCheck`, and `readInvite(token)` gives an invite's state with it. A wallet-api that does not send it means the check is on.

### Patch Changes

- 35856aa: The error `createWalletApiInjection` throws when wallet-api refuses a request now carries the HTTP `status` next to its `code`, so a wallet can tell an outage or a rate limit from a refusal. Its message and `code` do not change.
  - @appliedblockchain/giano-contracts@9.8.0

## 9.7.0

### Patch Changes

- Updated dependencies [d9c427c]
- Updated dependencies [82b41aa]
  - @appliedblockchain/giano-contracts@9.7.0

## 9.6.0

### Patch Changes

- Updated dependencies [d9943ae]
  - @appliedblockchain/giano-contracts@9.6.0

## 9.5.0

### Minor Changes

- 647dfb0: Passkey naming (openspec passkey-naming-ux).

  - wallet-kit: a wallet's first passkey is created under the tenant's brand name alone (`passkeyName(brand)` no longer appends the date; its `now` parameter is deprecated and ignored). Once the wallet address is known, the wallet asks the browser to rename it `<brand> · 0xABCD…1234` through the WebAuthn Signal API (`PublicKeyCredential.signalCurrentUserDetails`), where the browser offers it. Browsers without the API keep the brand name.
  - wallet-core: new optional injection method `getNameForWallet(walletAddress)`. When it is set, the provider signals that name for a new passkey's own user handle after creating it. The call is best effort and never fails or delays the connect. `createWalletApiInjection` gains `walletName` (supplies that method) and `onCredentialRegistered({ credentialId, walletAddress })`. A `signalPasskeyName` helper is exported.
  - wallet-kit: new `createWalletHost` option `nameNewPasskeys` (also a `WalletHostProvider` prop), off by default. When it is on, a connect that creates a wallet shows a consent of kind `created` (`PasskeyCreatedNotice`: wallet address, credential id, registry row, `rename(name)`) before the application hears back. Approving or rejecting it just closes it; it has no alternative and never opens the management view while the connect waits. `WalletRuntimes.takeRegistration` reports the passkey a connect registered; connects run one at a time through their `created` step, so a second connect cannot take the first one's passkey. `createHostNewPasskeys(walletApiUrl, credentialReadTimeoutMs?)` shows the step without storage details when the registry read takes longer than 5 seconds. A wallet UI that does not enable the option connects as before.
  - wallet-kit: on a device with no session and no passkey mark, approving a connect now creates a new wallet (connect choice `new`). It used to sign in with the stored user's passkeys when that user had some, which did not match the "Create a new wallet" label.

### Patch Changes

- @appliedblockchain/giano-contracts@9.5.0

## 9.4.1

### Patch Changes

- Updated dependencies [39e5ac7]
  - @appliedblockchain/giano-contracts@9.4.1

## 9.4.0

### Minor Changes

- 8a154dd: New sponsorship refusal reason `sender-limit` (JSON-RPC code -32012, retryable). wallet-api refuses a sponsorship authorisation with it when the wallet already holds the most live authorisations one sender may hold against the tenant's balance on a chain. It clears as the wallet's pending operations land or their reservations expire. Before, this case was reported as `insufficient-balance`, which told the user the application had run out of fee credit.

### Patch Changes

- 6807abe: Consent screens show what is actually signed, from the security review.

  - `invalidParamsReason` refuses `personal_sign` and `eth_sign` unless the message is a string (`-32602`), and the provider's `toPersonalMessageBytes` throws on a non-string. A non-string message used to skip the hidden-character check and still be signed.
  - `eth_signUserOperation` consent carries the calls the operation makes, decoded from its `callData` (new `userOperationCalls` in self-calls), so the user sees each target, value and data before the passkey prompt. A user operation with more calls than a `wallet_sendCalls` batch takes (`MAX_BATCH_CALLS`) is refused (`-32602`) before consent.
  - New `describeTypedData` export: shows only what the EIP-712 signature covers: the declarations of the types the domain and the message reach (so one value under two field types looks different), and their fields (unused types and keys outside `types` are dropped), escapes hidden or reordering characters, and flags Permit-like payloads. It takes the default domain fields from viem's `getTypesForEIP712Domain`, the signer's own rule, and throws (unrenderable) on a value its type cannot encode as shown, such as an object in a `string` field. `HIDDEN_CHARACTER` is now exported.
  - tx-describe refuses calldata whose static arguments are not canonically ABI-encoded (`decode-failed`), so a bool, address, int or bytesN word cannot display a different value than a strict contract acts on. The check gives up and refuses once offsets revisit the same data more than a canonical encoding can, counting offsets that point past the calldata, so crafted calldata cannot hang the consent screen.
  - tx-describe suppresses the native Value row only when a rendered amount field shows the same value. A mapping that lists `@.value` without rendering it as an amount no longer hides the ETH being sent.

- Updated dependencies [d3bdf66]
- Updated dependencies [f76d72b]
  - @appliedblockchain/giano-contracts@9.4.0

## 9.3.0

### Patch Changes

- Updated dependencies [f1ba72d]
  - @appliedblockchain/giano-contracts@9.3.0

## 9.2.0

### Minor Changes

- da6ac7b: A connect can use another passkey than the session's (QA-1 bug 6). On a device that holds passkeys for two wallets, connect used to land on the last signed-in wallet with no way to choose. The kit's connect offer under a session now has an alternative, `other-passkey`, and the wallet-core connect choice `other-passkey` makes the browser list every passkey the device holds for the wallet origin; the sign-in replaces the session. The account connected until then stays until the new one connects: a cancelled passkey prompt or a failed sign-in leaves it, and its cached signatures, as they were.

  When the new passkey signs in but its wallet cannot connect (it is not an owner on the session's chain, say), the previous session and external user id are put back and the new session is revoked, so the session never names a wallet other than the connected account. `GianoProviderInjection` gains an optional `snapshotSession()` hook for this; the wallet-api injection implements it.

  Connection grants are now tied to the wallet in use (its external user id). After a sign-in with another passkey, every application connected to the previous wallet gets `[]` from `eth_accounts` and must connect again, instead of being handed the new wallet's address. Grants saved by an earlier release name no wallet and are not honoured, so each application connects once more after the upgrade.

- de162ca: The provider answers `wallet_sendCalls` (EIP-5792 2.0.0): an application's batch of calls becomes one user operation.

  - New provider method `wallet_sendCalls`. Every call of the request is submitted, in the order given, as one `executeBatch` user operation: one signature, one passkey prompt, all calls or none. It answers `{ id }`, where `id` is the user operation's hash. It uses the same submission path as `eth_sendTransaction`, so fees, the paymaster hooks and `injection.submitUserOperation` behave as they do there.
  - New export `checkSendCallsRequest(params, { chainId, account })`. It returns the request's calls as `{ to, value, data }` and throws `SendCallsRequestError` with the EIP-5792 code for the first thing wrong:
    - `-32602`: the wrong shape, a `version` other than `2.0.0`, a batch with no call, a call with no `to` (a contract creation), or an `id` chosen by the application;
    - `5710`: a `chainId` other than the provider's chain;
    - `4100`: a `from` other than the connected account;
    - `5740`: more than `MAX_BATCH_CALLS` (10) calls;
    - `5700`: a capability, on the request or on a call, that is not marked `optional`. This includes `paymasterService`: the tenant's sponsorship rules decide who pays, not the application. An optional capability is ignored.
  - New exports `SendCallsRequestError`, `SEND_CALLS_ERRORS`, `SEND_CALLS_VERSION`, `MAX_BATCH_CALLS`, and the types `SendCallsRequest`, `SendCallsRequestCall`, `SendCallsCapability`, `SendCallsCall`, `SendCallsResponse` and `SendCallsErrorCode`.

  `atomicRequired` may be true or false: every batch is atomic.

### Patch Changes

- @appliedblockchain/giano-contracts@9.2.0

## 9.1.0

### Patch Changes

- @appliedblockchain/giano-contracts@9.1.0

## 9.0.1

### Patch Changes

- c3b7fba: Dependency updates (#325).

  - tx-describe: `@ethereum-sourcify/clear-signing` 0.4.1, and `@noble/hashes` 2.4.0, which is ESM-only, so the CommonJS build loads it through `require(esm)` (Node 20.19 or later).
  - connector: the Giano connector's `connect` accepts wagmi 2.16's `withCapabilities` parameter and then returns each account with empty capabilities, as wagmi's injected connector does. Built and tested against wagmi 2.19.5; the `wagmi` peer range is unchanged.
  - wallet-core: `ox` 1.9.1, whose signatures carry `r` and `s` as 32-byte hex strings; the passkey signature encoding converts them, so the encoded `WebAuthnAuth` is unchanged. `uuid` 14.0.3. Both are ESM-only, so wallet-core's CommonJS build, and wallet-kit's, which loads it, now load them through `require(esm)`: CommonJS consumers need Node 20.19 or later, or 22.12 or later, or a bundler. The ESM builds are unaffected.
  - @appliedblockchain/giano-contracts@9.0.1

## 9.0.0

### Patch Changes

- 619e9ee: `createGianoProvider` without `estimateFeesPerGas` now reads fees from the current chain (its EIP-1559 estimate, or `eth_gasPrice` as both fee fields on a chain without one, so the EntryPoint pays back what the bundler's legacy transaction costs) instead of a fixed 200 gwei / 2 gwei. The fixed figure was far above an L2's fees: it inflated the paymaster prefund and is refused by wallet-api's per-chain fee caps on OP Mainnet, Base and Base Sepolia. A request that carries both fee fields is no longer estimated at all, so it is not held up by a failed fee read. Any other failure of the fee read (a rate-limited or failed block read) is thrown, not priced at the gas price.
- Updated dependencies [853eabc]
  - @appliedblockchain/giano-contracts@9.0.0

## 8.0.0

### Minor Changes

- 906ce6e: A connect without a session can sign in with whichever passkey the device holds, instead of only the passkeys of the user its browser last knew. A device that joined a wallet from another device no longer creates a new wallet on its first connect, and a returning user on a fresh browser can sign in with their synced passkey.

  - wallet-core: a connect choice, `"existing" | "new" | null`, passed with the one connect: `eth_requestAccounts` with params `[{ connectChoice }]`, which reaches `getCredentialInfo({ connectChoice })` (new optional argument on the injection). `existing` asks the browser for any passkey it holds, with a challenge bound to no user (wallet-api's new `discoverable` option); `new` creates a wallet, under a fresh external user id when the stored one already has a wallet. That id is adopted only once the passkey is registered, so a cancelled prompt leaves the stored id unchanged. A session still decides. `setConnectChoice` also exists and is deprecated: a choice set there is shared by every request on the injection. `createWalletApiInjection`'s `credentialName` also accepts a function, called for each new passkey, and a new `onUnknownCredential` option is called when wallet-api does not know the passkey a sign-in used. A wallet-api error now carries its machine-readable `code`. `signInWithExistingPasskey` uses a discoverable challenge. `depositPasskeyIntoPendingAddition` accepts a `userName` function of the joined wallet's address, and returns `walletAddress`.
  - wallet-kit: a connect `PendingRequest` carries `connect` (`session`, `held-passkey` or `default`) and, when there is a choice, `approveAlternative`. The host sends the choice with that connect alone, and replaces whatever params the application sent for `eth_requestAccounts`. The device remembers that it holds a passkey (`hasPasskeyOnDevice`, `markPasskeyOnDevice`): from a sign-in, a registration, or joining a wallet from another device. It forgets it (`forgetPasskeyOnDevice`) when wallet-api does not know the passkey it signed in with, such as a joining passkey the other device declined, except while a passkey it deposited into a claim may still be approved (`markJoiningPasskeyOnDevice`). The management sign-in uses a passkey the device holds when it is known to hold one. New passkeys are named after their wallet when it is known, else after the local day they are created (`passkeyName`), so a picker can tell them apart.

- 43a5b7a: Member invites, security level 1 for adding a passkey (PS-3), for tenants a platform admin opts in.

  - **connector:** `provider.inviteMember({ label })` (or the `giano_inviteMember` request) asks the wallet's signed-in admin to invite a member and resolves with `{ inviteUrl, expiresAt }`, the link the application sends the member. It rejects with 4200 (`data.reason: "invites-not-enabled"`) when the tenant does not allow invites, and with -32602 for a label that is not 1 to 120 characters of text without control or formatting characters.
  - **wallet-kit:** the host turns `giano_inviteMember` into an `invite` consent request. The management controller lists the admin's `pendingInvites` and adds `createInvite`, `startApproveInvite`, `cancelInvite` and `joinFromInvite`, with the `invite` and `join` flows. New helpers: `inviteUrl`, `inviteTokenFromUrl`, `INVITE_APPROVAL_WARNING` and `INVITES_NOT_ENABLED_REASON`. The join flow waits for approval, and marks the device once approved, only on the device that set up the passkey (recorded by the token's hash); elsewhere a used link is an error (`invite-already-used`). Approval reads the invite again before anything is signed, and a wallet must render the new `invite` `preparing` step. Release a wallet origin with the invite and join screens together with this version: without them, `inviteMember` waits on a blank consent screen.
  - **wallet-core:** the management API adds `openInvite`, `listInvites` and `inviteStatus`. `claimPendingAddition` and `fillPendingAddition` also take `{ inviteToken }`, and `depositPasskeyIntoPendingAddition` takes `inviteToken` in place of `claimCode`. `me()` reports the tenant's `memberInvites` switch.

- 3f988cd: A wallet used from several devices now signs with the passkey this device holds, for the wallet the passkey is bound to. Before, the wallet-api injection used the user's first registered passkey: a device that joined a wallet through a pending addition could not connect (`Invalid credential`), and the first device could derive the joined passkey's own, empty account.

  - `createWalletApiInjection().getCredentialInfo()` takes the credential and the wallet address from the session (`GET /v1/me`). Without a session it offers every credential of the user, and the authenticator presents the ones it holds.
  - `GianoProviderInjection.onCredentialSignedIn` may return the wallet address the credential signs for, as `onCredentialCreated` already may. `true` keeps the old behaviour. The wallet-api injection returns the address from `authentication/verify`, and `eth_requestAccounts` connects to it.
  - `giano_restoreAccount` no longer restores from the first of several credentials. It returns `[]`, and the caller signs in.
  - New export `signInWithWebAuthn`: the passkey sign-in, returning the WebAuthn account and the address the injection named. `getWebAuthnAccount` is unchanged.
  - The wallet-api injection's `logout()` ends the session here first, as a logout, and then tells wallet-api. Before, removing the passkey in use (WM-30) revoked the session, the logout got a 401, and the wallet reported "Your session ended" in place of the removal's outcome.
  - wallet-kit: an owner change skips a chain where the account is not deployed before it restores the account there. A passkey added as an owner cannot connect to an undeployed account, so the chain was reported failed, and the change incomplete, instead of skipped.

- 8caf603: The wallet can tell passkeys apart by the device and browser they were added from, and the wallet origin has one sign-in.

  - wallet-core: `PasskeyAddedFrom` (`{ device, browser }`), optional on `RegistryCredential` and on `PendingAddition`, as wallet-api now reports it. The provider gains the internal `giano_clearAccount`, which drops its in-memory account with no event; the wallet host refuses it from an application.
  - wallet-kit: `OwnerRow.addedFrom`, and `addedFrom` on the add flow's `confirm-fingerprint` step, so a wallet can show where a new passkey was reported to be created before the user signs for it.
  - wallet-kit, **breaking change** (hence the major version): the management controller's `signIn` is now a discoverable sign-in with a passkey the device already holds, and no longer creates a passkey and a wallet when there is none. Use the new `createWallet()` for that, and offer it next to sign-in. `signInWithExistingPasskey` is a deprecated alias of `signIn`.
  - wallet-kit: a sign-in, a logout and a session ended by wallet-api drop every runtime's cached account, and an owner change checks the provider holds the account of the signed-in wallet before it signs, restoring it from the session otherwise.

- c5b80ab: The wallet can show where each passkey is stored (PS-1). wallet-api now reports, per credential, a `storage` object: the passkey provider named by the authenticator's AAGUID (for example Google Password Manager, Apple Passwords, 1Password), whether the passkey is synced, and whether it can be. wallet-core types it as `PasskeyStorage`, optional on `RegistryCredential` so an older wallet-api still works. wallet-kit carries it onto each `OwnerRow` as `storage` and re-exports the type. Storage is display only: it never decides anything.
- 1ad11fc: The wallet-api injection no longer sends the authenticator's name as the new passkey's label at registration. That name is for the passkey picker (the brand and the day), not a label for the user. Until the user names a passkey, a wallet shows it by the device and browser it was added from, the same way as a passkey added from another device. This changes what the public `credentialName` option does: it now reaches the authenticator's picker only. An integrator who passes `credentialName: "Work wallet"` gets a passkey with no name in wallet-api's registry; to label it, rename the credential after registration (`PATCH /v1/me/credentials/:id`).
- 2d439c9: A passkey added on-chain whose save failed can be saved later from the owner list, so leaving the "not saved yet" screen no longer leaves an owner that can never sign in.

  - wallet-core: `listUnsavedAdditions(publicKeys)` on the management API, and the `UnsavedAddition` type: of the keys named, the ones this wallet deposited and never bound (`POST /v1/wallet/pending-additions/unsaved`).
  - wallet-kit: `OwnerRow.unsaved` marks an on-chain owner the wallet holds such a key for, named as typed before the save failed while the controller knows it, and `saveUnsaved(row, name?)` binds it on the chains that list it, then reloads. A save refused as already used counts as saved, and a failed save sets no `error`. `ManagementState.unsavedUnknown` is true when wallet-api could not be asked.
  - wallet-kit: adding an address reads the owner set of the wallet fixed when the change starts, never a fallback to the address being added.

### Patch Changes

- dd36ef9: Wallet management reports what really happened, and stops before a passkey prompt that could not succeed.

  - wallet-kit: a chain that cannot be read fails the owner change instead of being skipped as "not deployed", so the change is not reported complete. `WalletRuntime.isAccountDeployed` resolves `null` when the chain cannot be read.
  - wallet-kit: when the owner is added on-chain but wallet-api fails to record the new passkey, the add flow's `done` step has `saveFailed` and `retrySave`, and `ok` is false until it is saved. One retry runs at a time (`retrying`), and a retry refused as `pending-consumed` counts as saved, since an earlier attempt saved the passkey and its answer was lost.
  - wallet-kit: a wallet deployed nowhere yet lists its own passkey as its owner, not as "not an owner"; when the chain that may hold the wallet cannot be read, the view is `unreadable`.
  - wallet-kit: removing the passkey in use ends the session here even if wallet-api cannot confirm it.
  - wallet-kit: a change stops before any passkey prompt when sponsorship cannot be checked, or when this device cannot load the wallet's account, which says to sign in again. A session that ended there signs the user out. An address that is already an owner on every chain where the account is deployed is refused at input (`already-owner`); an owner on some chains only can be added to the others, and the chains that list it are skipped.
  - wallet-kit: a cancelled or abandoned pending addition is declined as `cancelled`, apart from a refused fingerprint, so only the latter is alertable (WM-52). `rename` resolves whether it was saved. A settled slot stops the poll. Only wallet-api's refusal of the session signs the user out; a session replaced by a sign-in while a load was in flight does not.
  - wallet-core: `declinePendingAddition(id, reason?)` sends the reason.

- Updated dependencies [1b78bc5]
- Updated dependencies [11c7239]
  - @appliedblockchain/giano-contracts@8.0.0

## 7.2.2

### Patch Changes

- Updated dependencies [edf86f9]
  - @appliedblockchain/giano-contracts@7.2.2

## 7.2.1

### Patch Changes

- Updated dependencies [63aedfe]
- Updated dependencies [63aedfe]
  - @appliedblockchain/giano-contracts@7.2.1

## 7.2.0

### Patch Changes

- Updated dependencies [9191197]
- Updated dependencies [7031e4a]
- Updated dependencies [7b1d056]
- Updated dependencies [9191197]
  - @appliedblockchain/giano-contracts@7.2.0

## 7.1.0

### Patch Changes

- 072c3a9: Remove every non-null assertion (`!`) and explicit `any`. Biome now rejects both. No exported API or type changes, and valid input behaves as before. Changes for invalid input:
  - `createGianoProvider` throws the real configuration error (`Unknown chain: N`, `No bundler for chain N`, …) when it cannot select `initialChainId`. Before, the error was an unhandled promise rejection, and the provider returned `gianoClient: undefined`.
  - Where a missing value used to cause a `TypeError`, the code now throws an error that names the missing value. For example, the provider throws `GianoError("Giano not connected: …")` when it has no chain state.
- Updated dependencies [3f3e8db]
- Updated dependencies [c08878a]
- Updated dependencies [c950c90]
- Updated dependencies [4e7d63e]
- Updated dependencies [120ed8a]
- Updated dependencies [5f5d4c4]
- Updated dependencies [77deabf]
- Updated dependencies [91333c4]
- Updated dependencies [08288d7]
  - @appliedblockchain/giano-contracts@7.1.0

## 7.0.1

### Patch Changes

- 2c4283a: Keep three string helpers linear on long input (CodeQL js/polynomial-redos). `isBlockRangeError` searches each sentence for "limited to a" and then "range" without a regex, `formatUnits` trims trailing zeros without a regex, and `toBase64Url` removes at most two padding characters. The results for real input are unchanged.

  `formatUnits` now throws unless `decimals` is an integer from 0 to 255 (an ERC-20 `uint8`), and `describeTransaction` treats a token whose resolver returns an invalid `decimals` value as unresolved. An invalid `nativeCurrency.decimals` makes `describeTransaction` return `unknown` with reason `decode-failed`; it still never throws.

  - @appliedblockchain/giano-contracts@7.0.1

## 7.0.0

### Major Changes

- 802f12f: Lengthen the owner fingerprint from 30 bits to 80 bits. `ownerFingerprint` now returns sixteen Crockford base32 characters in four groups, `XXXX-XXXX-XXXX-XXXX`, instead of six characters as `XXX-XXX`.

  Both devices show this fingerprint when a passkey is added from a second device (WM-20). The comparison is the only check that stops the wallet-api operator from replacing the new device's key with its own. The operator receives the genuine key first and decides when the authorising device sees it, so it has unlimited time to search for a key with the same fingerprint. With 30 bits that search takes minutes on a GPU. With 80 bits it is not feasible.

  Every fingerprint changes, including the ones shown for existing owners. A client that parses or checks the old `XXX-XXX` format must accept the new one. Both devices must run this version: an older SDK on one device shows a different fingerprint, so the user sees a mismatch and declines the addition.

- 08bd62d: Bind the `signedStaticCall` signature to the call it authorises. Before, the owner signed only the function selector and `signedAt`. Anyone who saw one signature could make any read as the wallet for 30 minutes, for example a view that answers only `msg.sender == wallet`.

  `AuthenticatedStaticCaller` now hashes the selector, `signedAt`, the target and `keccak256(data)`. The new `staticCallHash(target, data, signedAt)` pure function returns this hash. `signedStaticCall` also rejects a `signedAt` later than `block.timestamp`, with the new `StaticCallSignatureNotYetValid` error. Before, a future `signedAt` made a signature last longer than the 30-minute lifetime. The other two errors are renamed: `SignatureExpired` is now `StaticCallSignatureExpired`, and `InvalidSignature` is now `StaticCallInvalidSignature`. `signedStaticCall` returns a target's revert data unchanged, so the new names let a client tell the wallet's errors from a target's. Deploy this as a new wallet implementation; the storage layout does not change. Contract release `v3` contains this change, and the two e2e devnet states are rebuilt from `v3`.

  In `giano-wallet-core`, `signStaticCallPermission` now takes `{ target, data, signedAt? }`. `signedAt` defaults to 30 seconds before the latest block timestamp. The contract rejects a future `signedAt`, so the SDK does not use the local clock, and the margin covers an RPC node that is a block or two behind. The new `staticCallHash` export returns the same hash as the contract. `signed_eth_call` keeps one signature per (account, target, calldata) instead of one signature for every read, and checks `to` and `data` before it asks for a signature. It renews a signature on the local clock, counted from when it was signed, so a local clock that differs from the chain's does not affect it. If the wallet rejects a cached signature, the provider removes it and signs again once. If the wallet also rejects the new signature, the provider removes that one too. Identical concurrent reads share one signature, and the provider asks for one passkey signature at a time. A read whose session ends (disconnect, chain switch or new account) before it finishes does not sign, cache or send anything, and fails with an error that asks the dApp to send it again.

  The signed message changes. This SDK works only with wallets that run the new implementation, and older SDKs fail against it.

### Minor Changes

- 2ab5e9b: New export `parseP256PublicKey` turns a passkey's public key into the `(x, y)` coordinates that `encodeAddOwnerPublicKey` and `publicKeyOwnerBytes` take. It accepts the SPKI key from `AuthenticatorAttestationResponse.getPublicKey()`, an uncompressed point (`0x04 ‖ x ‖ y`) or the bare `x ‖ y` coordinates, each as hex, a `Uint8Array` or an `ArrayBuffer`. It throws the new `InvalidP256PublicKeyError` for any other shape, for another algorithm or curve, for a compressed point, and for a point that is not on the P-256 curve.

  The provider now uses this helper when it registers a new passkey. Before, it took the last 64 bytes of the key without checks. Now it checks the key right after the passkey is created: a malformed key fails the connect request before the provider sends the credential to the wallet-api or connects an account.

  `depositPasskeyIntoPendingAddition` now returns the key this device created as `publicKey`, and computes `fingerprint` from it. Before, it returned the key that wallet-api echoed back. In the same-device flow the add-owner call is signed with that `publicKey`, so a wallet-api that echoed another key could have that key added while the screen showed the fingerprint of the device's own key. The function now parses the key with `parseP256PublicKey` before it deposits it, and throws the new `PendingAdditionKeyMismatchError` when wallet-api reports a different key.

- 1bc3447: Fix `personal_sign` and `eth_sign` so the signature covers the message the dApp sent. A 0x-prefixed hex message with whole bytes is now signed as its raw bytes, and any other message (including odd-length hex) as UTF-8 text. Before, the provider passed the hex spelling to `signMessage` as text, so signatures failed standard EIP-191 / ERC-1271 verification. Every Giano `personal_sign` and `eth_sign` signature changes with this release; a verifier written for the old output must switch to standard verification.

  New export `toPersonalMessageBytes` (from `giano-wallet-core`, re-exported by `giano-wallet-kit`) returns the exact bytes these methods sign, so a consent screen can show the same payload.

  New `giano-wallet-kit` export `describePersonalMessage` returns what a consent screen should show for these methods. It returns the signed bytes as text only when they are valid UTF-8 with no hidden character (control, bidi, zero-width or other default-ignorable characters, or a leading BOM). Otherwise it returns hex, with `rawHex: true` so the screen can warn the user.

- c59d890: A secondary owner can now connect to the shared smart account when the injection sets the new `address`. Before, a passkey added with `addOwnerPublicKey` always connected to the address derived from that passkey, which is a different, empty account, because the passkey was never part of the factory salt. The default wallet-api injection (`createWalletApiInjection`) does not set `address` yet, so a secondary owner who connects through the stock wallet-web or connector still lands on the derived account. A later wallet-api change will fix that.

  `CredentialInfo` has a new optional `address`: the smart account to connect to. `eth_requestAccounts` and `giano_restoreAccount` connect to it when the injection sets it, after a check that the passkey can sign for it. A deployed account must list the passkey as an owner (`isOwnerBytes`). An account that is not deployed yet must be the passkey's own derived address. When the check fails, the provider throws `GianoAccountOwnerError` and stays disconnected. It never falls back to the derived address. `giano_restoreAccount` throws this error too, where it otherwise returns `[]`. Without `address`, nothing changes.

  `address` applies only to an existing credential. Validation rejects it with `credentialId: null`, before the passkey prompt.

  New exports: `connectGianoSmartAccount`, which builds the account and runs the same check, and `GianoAccountOwnerError`.

- 0ef6cf7: A wallet-api session that wallet-api refuses now ends on the client (G5). Before, the client kept the dead token and threw a generic error.

  wallet-core:

  - A 401 from wallet-api to a request that carried the current session clears the token, calls `onSessionChanged(null)` and throws the new `SessionEndedError` (`code` 4100). This applies to the wallet-api injection, the management API and the ERC-7677 paymaster client. A 401 for a token a new sign-in replaced while the request was in flight ends nothing, and says to try again: the management API throws `session-replaced`, and the paymaster client a retryable `temporarily-unavailable` refusal. A 401 from wallet-api's paymaster endpoint is no longer reported as a `not-your-wallet` refusal. A 403 still is.
  - `WalletApiInjection` gains `logoutAll()` (sign out everywhere; resolves `false` when wallet-api could not confirm it), `onUnauthorized(token?)`, `onSessionEnded(listener)`, `isWalletApiUrl(url)` and `sessionFetch`, a fetch that attaches the session to wallet-api URLs only and ends it on wallet-api's 401. `isSessionEndedError()` finds the error inside viem's wrapped errors.
  - `createWalletManagementApi` and `createErc7677PaymasterClient` take an optional `onUnauthorized(token)`. The paymaster client also takes `sessionEndpoint` (default `true`): set it to `false` for a sponsorship service that is not wallet-api's, which then gets no token, and whose 401 stays a `not-your-wallet` refusal.
  - Fix: `logout()` now actually revokes the session on wallet-api. Its bodyless request used to declare a JSON content type, which wallet-api refused with 400, so only the local token was cleared. The injection now sends that header only when a request has a body.

  wallet-kit:

  - The bundler transport, the paymaster client and the management API all end the session through the injection. The paymaster client now reads the session from the injection instead of `localStorage`. The token goes only to wallet-api: a bundler or sponsorship service configured elsewhere no longer receives it, and its own 401 no longer signs the user out. `sessionHttp(url, sessionFetch)` and the last parameter of `bundlerOptions` now take the injection's `sessionFetch`.
  - A dApp request that fails because wallet-api ended the session is answered with EIP-1193 4100 "Unauthorized", not 4001 or an internal error. `toRpcError(error, isWalletApiUrl)` reads an HTTP 401 as that only when it came from wallet-api.
  - `SessionEndedError` and `isSessionEndedError` are re-exported.
  - The sponsorship pre-flight has a new `{ state: "session-ended" }`, and a `PendingRequest` gains `sessionEnded()`, which answers the dApp 4100. A review screen calls it to close a request whose session ended.
  - The management controller gains `logoutAll()` and a `notice` on its state (`session-ended`, `signed-out-everywhere`, `signed-out-everywhere-unconfirmed`). A refused session moves it to `signed-out` with that notice, instead of an error, and sign out everywhere with an already-refused session keeps `session-ended`.

  A custom wallet built on the injection should treat `SessionEndedError` as "sign in again". wallet-api also no longer sends `Access-Control-Allow-Credentials`, so the client must not send credentialed requests. The bearer header is all it needs.

### Patch Changes

- 0d5331e: `eth_signUserOperation` now checks the sender and signs with the same account instance. Before, a restore or login that replaced the account during the sender check made the new account sign the operation as itself.
- 4f5edcf: Document `giano-wallet-core` as the headless entrypoint for backends. The README now shows how to use the account and management exports in plain Node, and which passkey functions still need a browser. A new test keeps this true: it fails when a browser, React or RainbowKit package enters the dependency tree, or when the built package cannot load and sign a UserOperation in Node with no DOM globals.
- Updated dependencies [fd2ef19]
- Updated dependencies [7938cef]
- Updated dependencies [43a6ddc]
- Updated dependencies [af3fd88]
- Updated dependencies [8f28872]
- Updated dependencies [a8ceffb]
- Updated dependencies [68eadca]
- Updated dependencies [75a6c17]
- Updated dependencies [08bd62d]
  - @appliedblockchain/giano-contracts@7.0.0

## 6.0.1

### Patch Changes

- 67e7522: `eth_signUserOperation` now signs only for the connected chain and account. It rejects an operation whose `chainId` differs from the connected chain ("Chain mismatch") or whose `sender` differs from the connected account ("Address mismatch"). Before, a dApp could supply any `chainId` and get a signature that is valid on another chain.
  - @appliedblockchain/giano-contracts@6.0.1

## 6.0.0

### Minor Changes

- fc4164a: Add an optional wallet-owned passkeyDevicePreference setting to suggest mobile authentication through WebAuthn hybrid hints. Default browser choice, credential eligibility, user verification, and explicit enrollment behavior are preserved.

### Patch Changes

- Updated dependencies [4c85f2e]
  - @appliedblockchain/giano-contracts@6.0.0

## 5.0.0

### Major Changes

- 95a40c2: Move Giano from EntryPoint v0.7 to the final v0.9 release, including EIP-712 operation hashes, Cancun contract artifacts, bundler simulations, canonical deployment checks and configuration. Existing accounts and paymaster deposits require an explicit migration; old signed operations are incompatible. Require viem 2.57.10 or later for v0.9 types and hashing.
- eb8a25f: Require WebAuthn user verification (G4). The wallet contract in release v2 now rejects any passkey signature whose authenticator data lacks the UV flag, so presence alone (for example a security key used without its PIN) no longer authorises an operation or an ERC-1271 signature. `BaseCredentialInfo.userVerification` now accepts only `'required'`; `'preferred'` and `'discouraged'` are refused up front. wallet-api enforces the same rule at registration, sign-in and owner addition.

### Patch Changes

- 00f0c39: Runtime dependencies are now pinned to exact versions (ABIP-7): `zod@3.24.4` in contracts,
  `@noble/hashes@1.8.0` in tx-describe, `ox@0.7.1` and `uuid@11.1.1` in wallet-core, and `ulid@3.0.2`
  in wallet-transport. These are the versions every release already shipped and tested with. A project
  that wants a different version can choose it with its own package manager's overrides. Peer
  dependencies (`viem`, `react`, `wagmi`, `@rainbow-me/rainbowkit`) keep their semver ranges, so
  integrators still choose those versions themselves.
- Updated dependencies [95a40c2]
- Updated dependencies [00f0c39]
- Updated dependencies [544ac79]
- Updated dependencies [b448e54]
- Updated dependencies [eb8a25f]
  - @appliedblockchain/giano-contracts@5.0.0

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
- Updated dependencies [bc75e86]
- Updated dependencies [762221a]
- Updated dependencies [bb23680]
  - @appliedblockchain/giano-contracts@4.0.0

## 3.1.1

### Patch Changes

- cea82f2: Passkey signatures no longer fail about one time in 256. `r` and `s` are now decoded from the authenticator's DER bytes, not taken from ox's `parseAsn1Signature`, which misreads an `r` with a leading zero byte. The account then rejected the signature: `AA24 signature error` on user operations, `InvalidSignature()` on signed reads.
  - @appliedblockchain/giano-contracts@3.1.1

## 3.1.0

### Patch Changes

- Updated dependencies [344a793]
  - @appliedblockchain/giano-contracts@3.1.0

## 3.0.0

### Minor Changes

- 42753c8: New `@appliedblockchain/giano-wallet-core` package: the EIP-1193 provider, passkey smart
  account (`toGianoSmartAccount`), deployment helpers and the `GianoProviderInjection` seam
  (including the wallet-api reference injection) now live here, extracted from the connector
  with no behavior change. The connector re-exports everything, so existing imports keep
  working. Fee estimation is now injectable (`estimateFeesPerGas`) and the inverted hardcoded
  gas defaults (priority 400 gwei > max 200 gwei) are fixed.

### Patch Changes

- ca66fdc: Dependency audit: `uuid` 11.1.0 → 11.1.1 (GHSA-w5hq-g745-h8pq: missing buffer bounds check in v3/v5/v6). No API change.
- b6a635f: Pin Giano siblings exactly in published tarballs. Inter-package dependencies move from `workspace:^`
  to `workspace:*`, which pnpm rewrites at pack time to the sibling's exact version rather than a
  caret range — so installing one of the six installs that release, not a resolution across two.
- 42753c8: Phase 4: `ChainType.EVM` replaces the placeholder `HARDHAT` (kept as a 0-valued alias so
  existing encoded user ids still decode). Fixed-mode versioning now ships all Giano
  packages and images at one version — see COMPATIBILITY.md.
- 5b8b279: Verify paymaster sponsorship signatures using ECDSA recovery without inspecting or calling the signer during ERC-4337 validation. ERC-1271 sponsorship signers are no longer supported; existing contract signers must be replaced with ECDSA keys.

  Fix the raw prepare/sign/send user-operation flow across wallet popups, require consent for raw signing and authenticated reads, and preserve RainbowKit wallet metadata.

- Updated dependencies
- Updated dependencies [42753c8]
- Updated dependencies [42753c8]
- Updated dependencies [5b8b279]
- Updated dependencies [62a5d2c]
- Updated dependencies [fcd51ea]
  - @appliedblockchain/giano-contracts@3.0.0
