# @appliedblockchain/giano-wallet-kit

## 9.9.0

### Minor Changes

- b8af665: An application can end the Giano session on its own sign-out, so the next person on a shared browser is asked to sign in.

  - **Connector:** `provider.signOut()` disconnects the application and ends the wallet session on this browser. It opens no popup, needs no user gesture and survives a redirect. It resolves with `{ ended }`, false when the end of the session could not be confirmed. `disconnect()` keeps the wallet session, as before. Applications that share the wallet share the session, so it ends for all of them.
  - **Wallet kit:** the host answers `giano_getSignOutHandle` to a connected application, with a value that can end the current session and do nothing else. Before a connect, it checks a stored session with wallet-api also without `accountSelection`, so a session that has ended is no longer offered.
  - **Wallet core:** `WalletApiInjection` has `getSignOutHandle()`.

  Deploy wallet-api and the wallet first. With an older one, `signOut()` disconnects the application and resolves with `ended: false`.

### Patch Changes

- Updated dependencies [b8af665]
  - @appliedblockchain/giano-wallet-core@9.9.0
  - @appliedblockchain/giano-contracts@9.9.0
  - @appliedblockchain/giano-wallet-transport@9.9.0
  - @appliedblockchain/giano-tx-describe@9.9.0

## 9.8.0

### Minor Changes

- 96918b2: An application can guide its user to the right account on connect, and a new user can create their own account where someone else is signed in.

  - **Connector:** `createGianoWalletProvider` takes `loginHint`, the wallet address the application expects, and `prompt`, `"create"` or `"select_account"`. Each is a value or a function read at each connect, and can be given with one request in its params. An invalid value is left out with a console warning, and the connect continues. They guide the user and decide nothing: check the returned address.
  - **Wallet kit:** the host option `accountSelection` (also on `WalletHostProvider`), off by default, honours them. A wallet that enables it must render the new `connect.selection`, `approveNewAccount` and the request kind `account-mismatch`, which tells the user, before the application hears back, that the account is not the expected one.
  - **Wallet core:** `connectChoice: "new"`, given with a connect, creates a new account also when a session is open. Before, the session won. The new account's session replaces it once its passkey is registered.
  - **Wallet transport:** exports `loginHintOf` and `connectPromptOf`, the checks both sides share, and the type `ConnectPrompt`.

- 35856aa: Clearer wording and an optional error code for wallets built on the kit.

  - The messages the kit writes for the user say "account" for the Smart Account and "external address" for an owner that is an Ethereum address, where they said "wallet" and "account". A wallet that shows these messages gets the new text. Error codes and refusal reasons do not change.
  - An optional code now comes with each management message that is, or contains, raw text from a service, a network or the browser: `ManagementState.errorCode`, `code` on the `error` step of the add, address, remove, invite and repair flows, and `ChainProgress.code`. It is absent when the kit wrote the whole message for the user. The new code `sponsorship-unavailable` means that sponsorship could not be checked, so nothing was signed for that change or, in `ChainProgress`, on that network. A refusal of sponsorship gives its reason as the code. A failed `ChainProgress` with a `userOpHash` and a `code` was sent, but its confirmation could not be read.
  - The default brand name is "Giano", not "Giano Wallet". A wallet that sets no brand name shows it, and a new passkey created with it is named after it. Existing passkeys keep their names.

- 2cfbb65: An application can name a new passkey after its user, and no new passkey is named after a wallet address.

  - **Connector:** `createGianoWalletProvider` takes `passkeyUserName`, a string or a function read at each connect, such as the user's email. A passkey the connect creates is named `<brand> · <name>` in the user's password manager. An invalid name (not 1 to 120 characters, or with control, formatting or line separator characters) is left out with a console warning, and the connect continues.
  - **Wallet kit:** the host option `appPasskeyNames` (also on `WalletHostProvider`), off by default, accepts that name. A wallet that enables it must show the new `connect.newPasskeyName` on its connect screen.
  - **Wallet kit:** `passkeyName(brand, name?)` takes the user's name where it took a wallet address. An address now gives the brand alone. A first passkey is no longer renamed after its wallet's address, a passkey added from Manage or by a claim is named after the brand alone, and one created from a member invite is named `<brand> · <invite label>`. Existing passkeys keep their names.
  - **Wallet core:** the provider's `request` takes `{ passkeyName }` as a second argument for `eth_requestAccounts`, for a wallet to name the passkey of that one connect. A name in the params is ignored. The `userName` function of `depositPasskeyIntoPendingAddition` also receives the invite's label.
  - **Wallet transport:** exports `displayNameOf`, the check that invite labels and passkey names share.

- 0da0aba: A tenant can skip the fingerprint check on member invites. It stays on unless a Giano platform admin turns it off.

  - **Wallet kit:** the review of a member (`invite`, step `confirm`) and the member's waiting step (`join`, step `waiting`) have `fingerprintCheck`. When it is false, do not show the fingerprint. The review's `warning` is then `INVITE_APPROVAL_WARNING_NO_FINGERPRINT`, which still says that approving gives full control. Adding a device in real time keeps its comparison.
  - **Wallet core:** `TenantCapabilities.memberInvites` has an optional `fingerprintCheck`, and `readInvite(token)` gives an invite's state with it. A wallet-api that does not send it means the check is on.

- a2d7e09: An application can take its admin straight to the members waiting for approval.

  - **Connector:** `reviewPendingMembers()` opens only the pending members (`giano_reviewPendingMembers`). It takes nothing and resolves with nothing, like `openWalletManagement()`. It rejects with `4200` when the wallet has no such screen.
  - **Wallet kit:** the host option `pendingMembers` (also on `WalletHostProvider`), off by default, serves that request. A wallet that enables it must render the new request kind `pending-members`. The management state has `pendingInvitesKnown`, false when the invites could not be read.

  `openWalletManagement()` now behaves like the new request:

  - Closing the wallet window rejects with the code `4001`, instead of `"POPUP_CLOSED"`.
  - Calling it again while it is open brings the window to the front instead of closing it.
  - `provider.request({ method: "giano_openWalletManagement" })` no longer closes the wallet after five minutes.

- 5e8639d: New `describeSignInMessage`, which tells a sign screen how to show a Sign-In with Ethereum (EIP-4361) message. It parses the message strictly and compares its domain, address and chain with the request. The result is the text to show when they match, the list of differences when they do not, or `other` for a message to show in full.

### Patch Changes

- Updated dependencies [96918b2]
- Updated dependencies [2cfbb65]
- Updated dependencies [0da0aba]
- Updated dependencies [35856aa]
  - @appliedblockchain/giano-wallet-core@9.8.0
  - @appliedblockchain/giano-wallet-transport@9.8.0
  - @appliedblockchain/giano-contracts@9.8.0
  - @appliedblockchain/giano-tx-describe@9.8.0

## 9.7.0

### Patch Changes

- Updated dependencies [d9c427c]
- Updated dependencies [82b41aa]
  - @appliedblockchain/giano-contracts@9.7.0
  - @appliedblockchain/giano-wallet-core@9.7.0
  - @appliedblockchain/giano-wallet-transport@9.7.0
  - @appliedblockchain/giano-tx-describe@9.7.0

## 9.6.0

### Patch Changes

- Updated dependencies [d9943ae]
  - @appliedblockchain/giano-contracts@9.6.0
  - @appliedblockchain/giano-wallet-core@9.6.0
  - @appliedblockchain/giano-wallet-transport@9.6.0
  - @appliedblockchain/giano-tx-describe@9.6.0

## 9.5.0

### Minor Changes

- 647dfb0: Passkey naming (openspec passkey-naming-ux).

  - wallet-kit: a wallet's first passkey is created under the tenant's brand name alone (`passkeyName(brand)` no longer appends the date; its `now` parameter is deprecated and ignored). Once the wallet address is known, the wallet asks the browser to rename it `<brand> · 0xABCD…1234` through the WebAuthn Signal API (`PublicKeyCredential.signalCurrentUserDetails`), where the browser offers it. Browsers without the API keep the brand name.
  - wallet-core: new optional injection method `getNameForWallet(walletAddress)`. When it is set, the provider signals that name for a new passkey's own user handle after creating it. The call is best effort and never fails or delays the connect. `createWalletApiInjection` gains `walletName` (supplies that method) and `onCredentialRegistered({ credentialId, walletAddress })`. A `signalPasskeyName` helper is exported.
  - wallet-kit: new `createWalletHost` option `nameNewPasskeys` (also a `WalletHostProvider` prop), off by default. When it is on, a connect that creates a wallet shows a consent of kind `created` (`PasskeyCreatedNotice`: wallet address, credential id, registry row, `rename(name)`) before the application hears back. Approving or rejecting it just closes it; it has no alternative and never opens the management view while the connect waits. `WalletRuntimes.takeRegistration` reports the passkey a connect registered; connects run one at a time through their `created` step, so a second connect cannot take the first one's passkey. `createHostNewPasskeys(walletApiUrl, credentialReadTimeoutMs?)` shows the step without storage details when the registry read takes longer than 5 seconds. A wallet UI that does not enable the option connects as before.
  - wallet-kit: on a device with no session and no passkey mark, approving a connect now creates a new wallet (connect choice `new`). It used to sign in with the stored user's passkeys when that user had some, which did not match the "Create a new wallet" label.

### Patch Changes

- Updated dependencies [647dfb0]
  - @appliedblockchain/giano-wallet-core@9.5.0
  - @appliedblockchain/giano-contracts@9.5.0
  - @appliedblockchain/giano-wallet-transport@9.5.0
  - @appliedblockchain/giano-tx-describe@9.5.0

## 9.4.1

### Patch Changes

- Updated dependencies [39e5ac7]
  - @appliedblockchain/giano-contracts@9.4.1
  - @appliedblockchain/giano-wallet-core@9.4.1
  - @appliedblockchain/giano-wallet-transport@9.4.1
  - @appliedblockchain/giano-tx-describe@9.4.1

## 9.4.0

### Minor Changes

- 6807abe: Consent screens show what is actually signed, from the security review.

  - `invalidParamsReason` refuses `personal_sign` and `eth_sign` unless the message is a string (`-32602`), and the provider's `toPersonalMessageBytes` throws on a non-string. A non-string message used to skip the hidden-character check and still be signed.
  - `eth_signUserOperation` consent carries the calls the operation makes, decoded from its `callData` (new `userOperationCalls` in self-calls), so the user sees each target, value and data before the passkey prompt. A user operation with more calls than a `wallet_sendCalls` batch takes (`MAX_BATCH_CALLS`) is refused (`-32602`) before consent.
  - New `describeTypedData` export: shows only what the EIP-712 signature covers: the declarations of the types the domain and the message reach (so one value under two field types looks different), and their fields (unused types and keys outside `types` are dropped), escapes hidden or reordering characters, and flags Permit-like payloads. It takes the default domain fields from viem's `getTypesForEIP712Domain`, the signer's own rule, and throws (unrenderable) on a value its type cannot encode as shown, such as an object in a `string` field. `HIDDEN_CHARACTER` is now exported.
  - tx-describe refuses calldata whose static arguments are not canonically ABI-encoded (`decode-failed`), so a bool, address, int or bytesN word cannot display a different value than a strict contract acts on. The check gives up and refuses once offsets revisit the same data more than a canonical encoding can, counting offsets that point past the calldata, so crafted calldata cannot hang the consent screen.
  - tx-describe suppresses the native Value row only when a rendered amount field shows the same value. A mapping that lists `@.value` without rendering it as an amount no longer hides the ETH being sent.

### Patch Changes

- 165046f: On a chain without EIP-1559 fees, the wallet runtime now prices user operations with `maxFeePerGas` and `maxPriorityFeePerGas` both at the chain's gas price, as `giano-wallet-core` already does. It used to set `maxFeePerGas` to twice the gas price, which the Giano bundler now refuses on such chains: it sends a legacy transaction at `maxFeePerGas`, and the EntryPoint reimburses that in full only when the two fees are equal.
- Updated dependencies [d3bdf66]
- Updated dependencies [6807abe]
- Updated dependencies [f76d72b]
- Updated dependencies [8a154dd]
  - @appliedblockchain/giano-contracts@9.4.0
  - @appliedblockchain/giano-wallet-transport@9.4.0
  - @appliedblockchain/giano-wallet-core@9.4.0
  - @appliedblockchain/giano-tx-describe@9.4.0

## 9.3.0

### Patch Changes

- Updated dependencies [f1ba72d]
  - @appliedblockchain/giano-contracts@9.3.0
  - @appliedblockchain/giano-wallet-core@9.3.0
  - @appliedblockchain/giano-wallet-transport@9.3.0
  - @appliedblockchain/giano-tx-describe@9.3.0

## 9.2.0

### Minor Changes

- da6ac7b: Malformed requests are refused as invalid params (QA-1 bugs 1 and 2). An `eth_sendTransaction` whose `to` is not a 20-byte hex address or whose `data` is not hex, and a `signed_eth_call` without `to` or `data`, are refused with JSON-RPC -32602: by the connector before the popup opens, and by the wallet host before consent. They no longer reach a review screen that showed them as a temporary sponsorship outage. wallet-transport exports `invalidParamsReason` and `RPC_ERRORS.INVALID_PARAMS`. The kit's sponsorship pre-flight has a new `invalid` state for a transaction that cannot be encoded, kept apart from `unavailable` (an outage worth retrying).
- da6ac7b: A passkey that is not an owner of the wallet on the session's chain is no longer refused silently (QA-1 bug 5). This happens to a passkey or member added while the wallet was not deployed on that chain. The wallet tells the user why on its own screen, and the application then gets EIP-1193 4100 with `data.reason: "not-an-owner-on-chain"` (`NOT_AN_OWNER_REASON`, exported by wallet-transport) instead of a generic -32603. The kit adds a `refusal` kind of pending request (params: `RefusalNotice`), which a wallet UI shows and closes with `approve()` or `reject()`. `toRpcError` also maps a passkey prompt cancelled under an ox wrapper to 4001.

  **A wallet UI must handle the new `refusal` kind.** A UI that branches on `pending.kind` with a chain of `if`s still compiles, and the refusal then falls through to its last branch: a signature screen, in the pattern `specs/INTEGRATION.md` used to show. Add a `refusal` branch that shows the reason with one close button, or switch over `pending.kind` exhaustively so a later kind fails to compile.

  The refusal also reaches the application when the user closes the wallet window instead of pressing Close, and when the request times out while the screen is up: the wallet announces the error to the application before it shows the screen (the reserved event `PENDING_ERROR_EVENT`, `giano:pending-error`, from `RequestContext.announceError`), and the application settles the request with it, EIP-1193 4100 with `data.reason: "not-an-owner-on-chain"`, in place of `POPUP_CLOSED` or `REQUEST_TIMEOUT`. A client that does not know the event ignores it.

- da6ac7b: A connect can use another passkey than the session's (QA-1 bug 6). On a device that holds passkeys for two wallets, connect used to land on the last signed-in wallet with no way to choose. The kit's connect offer under a session now has an alternative, `other-passkey`, and the wallet-core connect choice `other-passkey` makes the browser list every passkey the device holds for the wallet origin; the sign-in replaces the session. The account connected until then stays until the new one connects: a cancelled passkey prompt or a failed sign-in leaves it, and its cached signatures, as they were.

  When the new passkey signs in but its wallet cannot connect (it is not an owner on the session's chain, say), the previous session and external user id are put back and the new session is revoked, so the session never names a wallet other than the connected account. `GianoProviderInjection` gains an optional `snapshotSession()` hook for this; the wallet-api injection implements it.

  Connection grants are now tied to the wallet in use (its external user id). After a sign-in with another passkey, every application connected to the previous wallet gets `[]` from `eth_accounts` and must connect again, instead of being handed the new wallet's address. Grants saved by an earlier release name no wallet and are not honoured, so each application connects once more after the upgrade.

- da6ac7b: The management controller now says which owners are missing on which deployed network and can add them there. An owner added while the wallet was not deployed on a network was skipped there, and nothing added it later. `state.ownerPresence` lists every owner with the networks that list it (`listedOn`) and the deployed networks that do not (`missingOn`). When the sets differ, `state.repair` is the plan: the passkeys to add on each network, the networks the signed-in passkey cannot sign for (`blockedChains`), owners the registry shows removed, which are never added back, and Ethereum accounts (`addressOwners`), which the repair never adds: the registry keeps no row for them, so nothing tells an account never added on a network from one removed there, and the user adds one by hand if it should own the wallet there. `startRepairOwners()` opens a `repair` flow: the same pre-flight as the other owner changes, a confirm step that shows the exact plan and needs `acknowledge(true)` before `approve()`, then one consented, sponsored self-call per owner and network. The repair never removes an owner, and it reads the registry again right before each passkey addition: a passkey removed meanwhile on another device, or a registry that cannot be read, fails that network instead of adding it back. `applyOwnerChange` takes an optional `chainIds` to change only those chains.
- da6ac7b: Management flows (QA-1):

  - The new device's `claim` flow now waits for the authorising device's decision after the deposit and ends in a new `approved`, `declined` or `expired` step, so a declined addition is no longer left unsaid on the joining device. It polls the claim endpoint with the claim code, backing off like the invite join. `expired` is not final: wallet-api still binds a slot approved just before its deadline once the chain confirms, so the flow keeps checking for 10 minutes (`CLAIM_EXPIRED_GRACE_MS`) and turns to `approved` if it is bound. A claim answer that arrives after its flow was dismissed no longer touches a newer flow's polling.
  - A dismissed passkey prompt is reported as `cancelled` in the claim and join flows, also when ox wraps the browser's `NotAllowedError` (for instance in `Registration.CreateFailedError`), instead of as a network failure.
  - A claim that failed on an unknown code (a likely typo) or a cancelled prompt keeps the code when the user goes back to edit it.
  - The second-device `confirm-fingerprint` step has an optional `cancel()`: it declines the slot as `cancelled`, which is not recorded as a fingerprint mismatch.

- de162ca: The wallet origin accepts `wallet_sendCalls` (EIP-5792): an application's batch of calls gets one consent, one passkey prompt and one user operation.

  - The host treats `wallet_sendCalls` as a `transaction` consent. It needs the origin's connection grant, restores a lost account without a prompt, and refuses a batch in which any call targets the account itself with calldata, before consent and again after it.
  - The host checks a batch before it raises consent, and refuses it with the EIP-5792 code: `5710` for another chain, `4100` for a `from` other than the connected account, `5740` for more than 10 calls, `5700` for a capability not marked `optional` (including `paymasterService`), and `-32602` for a malformed request, a `version` other than `2.0.0`, a batch with no call, a call with no `to`, or an `id` chosen by the application.
  - An `eth_sendTransaction` whose `value` is not a number, or is negative, is refused with `-32602` before consent. It was shown to the user for approval, and the provider then failed to submit it.
  - `PendingRequest` has a new field `calls` (new type `RequestCall`) on every `transaction` request: one entry for `eth_sendTransaction`, every call for `wallet_sendCalls`. `params` is unchanged. An approved batch is forwarded to the provider with exactly these calls, bound to the account they were checked against.
  - `WalletRuntime.describeCalls(calls)`: one description per call, in order, each as `describeTransaction` describes it alone. It fetches the tenant's mappings at most once for the batch and never rejects.
  - `WalletRuntime.checkSponsorship` also accepts an array of calls. It asks the sponsorship service once, about the `executeBatch` callData the provider will submit.
  - `checkSelfCall` reads the calls of a `wallet_sendCalls` request.

  A wallet UI built on the kit must render `calls` for a batch to be readable: a view that reads only `params[0]` as a transaction shows nothing useful for `wallet_sendCalls`. See `specs/WALLET-SDK-SPECS.md` §3.1, §4 and §6.

### Patch Changes

- Updated dependencies [da6ac7b]
- Updated dependencies [da6ac7b]
- Updated dependencies [da6ac7b]
- Updated dependencies [da6ac7b]
- Updated dependencies [de162ca]
  - @appliedblockchain/giano-wallet-transport@9.2.0
  - @appliedblockchain/giano-wallet-core@9.2.0
  - @appliedblockchain/giano-contracts@9.2.0
  - @appliedblockchain/giano-tx-describe@9.2.0

## 9.1.0

### Patch Changes

- @appliedblockchain/giano-contracts@9.1.0
- @appliedblockchain/giano-wallet-core@9.1.0
- @appliedblockchain/giano-wallet-transport@9.1.0
- @appliedblockchain/giano-tx-describe@9.1.0

## 9.0.1

### Patch Changes

- Updated dependencies [c3b7fba]
  - @appliedblockchain/giano-tx-describe@9.0.1
  - @appliedblockchain/giano-wallet-core@9.0.1
  - @appliedblockchain/giano-contracts@9.0.1
  - @appliedblockchain/giano-wallet-transport@9.0.1

## 9.0.0

### Major Changes

- 8401fb6: `loadWalletConfig` reads the tenant's `allowedDappOrigins`, `branding` and `rpId` from wallet-api's `/v1/tenant-config`, and nowhere else (openspec `tenant-config-endpoint`, `remove-file-tenant-config`). wallet-api resolves the tenant by the page's host, so one wallet-web container can serve several tenants, each with its own dApp allowlist. The new `TenantWalletConfig` type names the three values.

  **Breaking:** `RawWalletConfig`, the config file format, no longer has `allowedDappOrigins`, `rpId` or `branding`, and `resolveWalletConfig` ignores them in an old file. When the host is no tenant (404), or the request fails (a network error, more than 5 seconds, another status, a body of another shape), the wallet logs a warning and uses the defaults: it accepts no dApp, takes the page's host name as `rpId`, and shows "Giano Wallet". A wallet that builds its `WalletConfig` in code does not change.

### Patch Changes

- f661d5a: An owner change no longer stops at a sponsorship refusal: that chain is refused and the remaining chains are still asked and applied. Every refusal can differ between chains, because the tenant's sponsorship settings are stored per chain and its balance comes from each chain's ledger. When chains refuse for different reasons, the reported refusal is one about the tenant's settings over one about a paymaster that has not registered or has disabled the tenant. The `refused` management flow now carries the refusal's `ruleResults`. Adding a passkey or an address, and approving a member invite, is refused before the ceremony only when every served chain where the account is deployed refuses: a refusal on the first chain no longer blocks adding an owner on a later chain that sponsors it, and a chain where the account is not deployed (which the change skips) no longer lets the ceremony start. An ended session on any chain signs the user out, and a refusal is shown over another chain that was unavailable. When the account is deployed on no served chain, the flow stops before the ceremony and says so, instead of asking the user to sign in again.
- Updated dependencies [853eabc]
- Updated dependencies [619e9ee]
  - @appliedblockchain/giano-contracts@9.0.0
  - @appliedblockchain/giano-wallet-core@9.0.0
  - @appliedblockchain/giano-wallet-transport@9.0.0
  - @appliedblockchain/giano-tx-describe@9.0.0

## 8.0.0

### Major Changes

- 1c64240: Member invites, after review (PS-3):

  - **Breaking change** (hence the major version): the `join` flow's `error` step has `retry` only when a retry can help. It is absent for a final answer about the invite (`FINAL_JOIN_CODES`, now exported): a link that is not valid or unknown, one someone else used, an invite declined, expired or already approved, or invites turned off. `retry` is optional on that step, so an app that calls `flow.retry()` must check it first; a wallet can show "Try again" exactly when it is present.
  - The device's record of an invite it joined is deleted once past its window when it is read, not only at the next write: it holds the invite's label, which can name a person.
  - A reopened invite link shows who the invite is for again: the label is remembered with the device's record of the passkey it set up.
  - Decline on an invite works only from the confirm screen. Once Approve was pressed, a Decline does nothing.

- 8caf603: The wallet can tell passkeys apart by the device and browser they were added from, and the wallet origin has one sign-in.

  - wallet-core: `PasskeyAddedFrom` (`{ device, browser }`), optional on `RegistryCredential` and on `PendingAddition`, as wallet-api now reports it. The provider gains the internal `giano_clearAccount`, which drops its in-memory account with no event; the wallet host refuses it from an application.
  - wallet-kit: `OwnerRow.addedFrom`, and `addedFrom` on the add flow's `confirm-fingerprint` step, so a wallet can show where a new passkey was reported to be created before the user signs for it.
  - wallet-kit, **breaking change** (hence the major version): the management controller's `signIn` is now a discoverable sign-in with a passkey the device already holds, and no longer creates a passkey and a wallet when there is none. Use the new `createWallet()` for that, and offer it next to sign-in. `signInWithExistingPasskey` is a deprecated alias of `signIn`.
  - wallet-kit: a sign-in, a logout and a session ended by wallet-api drop every runtime's cached account, and an owner change checks the provider holds the account of the signed-in wallet before it signs, restoring it from the session otherwise.

### Minor Changes

- 906ce6e: A connect without a session can sign in with whichever passkey the device holds, instead of only the passkeys of the user its browser last knew. A device that joined a wallet from another device no longer creates a new wallet on its first connect, and a returning user on a fresh browser can sign in with their synced passkey.

  - wallet-core: a connect choice, `"existing" | "new" | null`, passed with the one connect: `eth_requestAccounts` with params `[{ connectChoice }]`, which reaches `getCredentialInfo({ connectChoice })` (new optional argument on the injection). `existing` asks the browser for any passkey it holds, with a challenge bound to no user (wallet-api's new `discoverable` option); `new` creates a wallet, under a fresh external user id when the stored one already has a wallet. That id is adopted only once the passkey is registered, so a cancelled prompt leaves the stored id unchanged. A session still decides. `setConnectChoice` also exists and is deprecated: a choice set there is shared by every request on the injection. `createWalletApiInjection`'s `credentialName` also accepts a function, called for each new passkey, and a new `onUnknownCredential` option is called when wallet-api does not know the passkey a sign-in used. A wallet-api error now carries its machine-readable `code`. `signInWithExistingPasskey` uses a discoverable challenge. `depositPasskeyIntoPendingAddition` accepts a `userName` function of the joined wallet's address, and returns `walletAddress`.
  - wallet-kit: a connect `PendingRequest` carries `connect` (`session`, `held-passkey` or `default`) and, when there is a choice, `approveAlternative`. The host sends the choice with that connect alone, and replaces whatever params the application sent for `eth_requestAccounts`. The device remembers that it holds a passkey (`hasPasskeyOnDevice`, `markPasskeyOnDevice`): from a sign-in, a registration, or joining a wallet from another device. It forgets it (`forgetPasskeyOnDevice`) when wallet-api does not know the passkey it signed in with, such as a joining passkey the other device declined, except while a passkey it deposited into a claim may still be approved (`markJoiningPasskeyOnDevice`). The management sign-in uses a passkey the device holds when it is known to hold one. New passkeys are named after their wallet when it is known, else after the local day they are created (`passkeyName`), so a picker can tell them apart.

- dd36ef9: Wallet management reports what really happened, and stops before a passkey prompt that could not succeed.

  - wallet-kit: a chain that cannot be read fails the owner change instead of being skipped as "not deployed", so the change is not reported complete. `WalletRuntime.isAccountDeployed` resolves `null` when the chain cannot be read.
  - wallet-kit: when the owner is added on-chain but wallet-api fails to record the new passkey, the add flow's `done` step has `saveFailed` and `retrySave`, and `ok` is false until it is saved. One retry runs at a time (`retrying`), and a retry refused as `pending-consumed` counts as saved, since an earlier attempt saved the passkey and its answer was lost.
  - wallet-kit: a wallet deployed nowhere yet lists its own passkey as its owner, not as "not an owner"; when the chain that may hold the wallet cannot be read, the view is `unreadable`.
  - wallet-kit: removing the passkey in use ends the session here even if wallet-api cannot confirm it.
  - wallet-kit: a change stops before any passkey prompt when sponsorship cannot be checked, or when this device cannot load the wallet's account, which says to sign in again. A session that ended there signs the user out. An address that is already an owner on every chain where the account is deployed is refused at input (`already-owner`); an owner on some chains only can be added to the others, and the chains that list it are skipped.
  - wallet-kit: a cancelled or abandoned pending addition is declined as `cancelled`, apart from a refused fingerprint, so only the latter is alertable (WM-52). `rename` resolves whether it was saved. A settled slot stops the poll. Only wallet-api's refusal of the session signs the user out; a session replaced by a sign-in while a load was in flight does not.
  - wallet-core: `declinePendingAddition(id, reason?)` sends the reason.

- 43a5b7a: Member invites, security level 1 for adding a passkey (PS-3), for tenants a platform admin opts in.

  - **connector:** `provider.inviteMember({ label })` (or the `giano_inviteMember` request) asks the wallet's signed-in admin to invite a member and resolves with `{ inviteUrl, expiresAt }`, the link the application sends the member. It rejects with 4200 (`data.reason: "invites-not-enabled"`) when the tenant does not allow invites, and with -32602 for a label that is not 1 to 120 characters of text without control or formatting characters.
  - **wallet-kit:** the host turns `giano_inviteMember` into an `invite` consent request. The management controller lists the admin's `pendingInvites` and adds `createInvite`, `startApproveInvite`, `cancelInvite` and `joinFromInvite`, with the `invite` and `join` flows. New helpers: `inviteUrl`, `inviteTokenFromUrl`, `INVITE_APPROVAL_WARNING` and `INVITES_NOT_ENABLED_REASON`. The join flow waits for approval, and marks the device once approved, only on the device that set up the passkey (recorded by the token's hash); elsewhere a used link is an error (`invite-already-used`). Approval reads the invite again before anything is signed, and a wallet must render the new `invite` `preparing` step. Release a wallet origin with the invite and join screens together with this version: without them, `inviteMember` waits on a blank consent screen.
  - **wallet-core:** the management API adds `openInvite`, `listInvites` and `inviteStatus`. `claimPendingAddition` and `fillPendingAddition` also take `{ inviteToken }`, and `depositPasskeyIntoPendingAddition` takes `inviteToken` in place of `claimCode`. `me()` reports the tenant's `memberInvites` switch.

- 50ad509: A second device can join a wallet by scanning a QR code (PS-2). The add flow's `claim-code` step carries `pairingUrl`: the wallet origin with the claim code in its fragment, which a wallet renders as a QR code. It is null on an opaque origin, where only typing the code works. `claimCodeFromUrl` reads the code back from such a link, `pairingUrl` builds one, and `startClaimOnThisDevice(code)` starts the claim with the code filled in. A claim survives the end of an expired stored session, since it needs none, and "try again" after a network failure keeps the code. The code only routes the new device: adding its passkey still needs the authorising device's signature after the fingerprint comparison, and typing the code still works.
- c5b80ab: The wallet can show where each passkey is stored (PS-1). wallet-api now reports, per credential, a `storage` object: the passkey provider named by the authenticator's AAGUID (for example Google Password Manager, Apple Passwords, 1Password), whether the passkey is synced, and whether it can be. wallet-core types it as `PasskeyStorage`, optional on `RegistryCredential` so an older wallet-api still works. wallet-kit carries it onto each `OwnerRow` as `storage` and re-exports the type. Storage is display only: it never decides anything.
- 2d439c9: A passkey added on-chain whose save failed can be saved later from the owner list, so leaving the "not saved yet" screen no longer leaves an owner that can never sign in.

  - wallet-core: `listUnsavedAdditions(publicKeys)` on the management API, and the `UnsavedAddition` type: of the keys named, the ones this wallet deposited and never bound (`POST /v1/wallet/pending-additions/unsaved`).
  - wallet-kit: `OwnerRow.unsaved` marks an on-chain owner the wallet holds such a key for, named as typed before the save failed while the controller knows it, and `saveUnsaved(row, name?)` binds it on the chains that list it, then reloads. A save refused as already used counts as saved, and a failed save sets no `error`. `ManagementState.unsavedUnknown` is true when wallet-api could not be asked.
  - wallet-kit: adding an address reads the owner set of the wallet fixed when the change starts, never a fallback to the address being added.

- ca2243b: `loadWalletConfig({ tenantConfig: true })` also reads wallet-api's `/v1/tenant-config` and prefers its `allowedDappOrigins`, `branding` and `rpId` to the config file's (openspec `tenant-config-endpoint`). wallet-api resolves the tenant by the page's host, so one wallet-web container can serve several tenants, each with its own dApp allowlist. When the host is no tenant (404), the file's values stand. When the request fails in any other way (a network error, more than 5 seconds, another status, a body of another shape), the wallet keeps the file's branding and rpId but accepts no dApp, because the file's list may belong to another tenant of the same container. Without the option, nothing changes. The new `TenantWalletConfig` type names the three values.

### Patch Changes

- 3f988cd: A wallet used from several devices now signs with the passkey this device holds, for the wallet the passkey is bound to. Before, the wallet-api injection used the user's first registered passkey: a device that joined a wallet through a pending addition could not connect (`Invalid credential`), and the first device could derive the joined passkey's own, empty account.

  - `createWalletApiInjection().getCredentialInfo()` takes the credential and the wallet address from the session (`GET /v1/me`). Without a session it offers every credential of the user, and the authenticator presents the ones it holds.
  - `GianoProviderInjection.onCredentialSignedIn` may return the wallet address the credential signs for, as `onCredentialCreated` already may. `true` keeps the old behaviour. The wallet-api injection returns the address from `authentication/verify`, and `eth_requestAccounts` connects to it.
  - `giano_restoreAccount` no longer restores from the first of several credentials. It returns `[]`, and the caller signs in.
  - New export `signInWithWebAuthn`: the passkey sign-in, returning the WebAuthn account and the address the injection named. `getWebAuthnAccount` is unchanged.
  - The wallet-api injection's `logout()` ends the session here first, as a logout, and then tells wallet-api. Before, removing the passkey in use (WM-30) revoked the session, the logout got a 401, and the wallet reported "Your session ended" in place of the removal's outcome.
  - wallet-kit: an owner change skips a chain where the account is not deployed before it restores the account there. A passkey added as an owner cannot connect to an undeployed account, so the chain was reported failed, and the change incomplete, instead of skipped.

- Updated dependencies [906ce6e]
- Updated dependencies [dd36ef9]
- Updated dependencies [43a5b7a]
- Updated dependencies [3f988cd]
- Updated dependencies [8caf603]
- Updated dependencies [c5b80ab]
- Updated dependencies [1ad11fc]
- Updated dependencies [2d439c9]
- Updated dependencies [1b78bc5]
- Updated dependencies [11c7239]
  - @appliedblockchain/giano-wallet-core@8.0.0
  - @appliedblockchain/giano-contracts@8.0.0
  - @appliedblockchain/giano-wallet-transport@8.0.0
  - @appliedblockchain/giano-tx-describe@8.0.0

## 7.2.2

### Patch Changes

- Updated dependencies [edf86f9]
  - @appliedblockchain/giano-contracts@7.2.2
  - @appliedblockchain/giano-wallet-core@7.2.2
  - @appliedblockchain/giano-wallet-transport@7.2.2
  - @appliedblockchain/giano-tx-describe@7.2.2

## 7.2.1

### Patch Changes

- 63aedfe: The wallet kit names the local Silent Data chain 31339 "Local devnet SD" when a configuration gives no name. It now takes every such name from giano-contracts' `defaultChainName`, instead of keeping its own copy of the list (H6).
- Updated dependencies [63aedfe]
- Updated dependencies [63aedfe]
  - @appliedblockchain/giano-contracts@7.2.1
  - @appliedblockchain/giano-wallet-core@7.2.1
  - @appliedblockchain/giano-wallet-transport@7.2.1
  - @appliedblockchain/giano-tx-describe@7.2.1

## 7.2.0

### Patch Changes

- Updated dependencies [9191197]
- Updated dependencies [7031e4a]
- Updated dependencies [7b1d056]
- Updated dependencies [9191197]
  - @appliedblockchain/giano-contracts@7.2.0
  - @appliedblockchain/giano-wallet-core@7.2.0
  - @appliedblockchain/giano-wallet-transport@7.2.0
  - @appliedblockchain/giano-tx-describe@7.2.0

## 7.1.0

### Patch Changes

- 072c3a9: Remove every non-null assertion (`!`) and explicit `any`. Biome now rejects both. No exported API or type changes, and valid input behaves as before. Changes for invalid input:
  - `createGianoProvider` throws the real configuration error (`Unknown chain: N`, `No bundler for chain N`, …) when it cannot select `initialChainId`. Before, the error was an unhandled promise rejection, and the provider returned `gianoClient: undefined`.
  - Where a missing value used to cause a `TypeError`, the code now throws an error that names the missing value. For example, the provider throws `GianoError("Giano not connected: …")` when it has no chain state.
- Updated dependencies [3f3e8db]
- Updated dependencies [c08878a]
- Updated dependencies [c950c90]
- Updated dependencies [072c3a9]
- Updated dependencies [4e7d63e]
- Updated dependencies [120ed8a]
- Updated dependencies [5f5d4c4]
- Updated dependencies [77deabf]
- Updated dependencies [91333c4]
- Updated dependencies [08288d7]
  - @appliedblockchain/giano-contracts@7.1.0
  - @appliedblockchain/giano-wallet-core@7.1.0
  - @appliedblockchain/giano-wallet-transport@7.1.0
  - @appliedblockchain/giano-tx-describe@7.1.0

## 7.0.1

### Patch Changes

- Updated dependencies [2c4283a]
  - @appliedblockchain/giano-tx-describe@7.0.1
  - @appliedblockchain/giano-wallet-core@7.0.1
  - @appliedblockchain/giano-contracts@7.0.1
  - @appliedblockchain/giano-wallet-transport@7.0.1

## 7.0.0

### Minor Changes

- 1bc3447: Fix `personal_sign` and `eth_sign` so the signature covers the message the dApp sent. A 0x-prefixed hex message with whole bytes is now signed as its raw bytes, and any other message (including odd-length hex) as UTF-8 text. Before, the provider passed the hex spelling to `signMessage` as text, so signatures failed standard EIP-191 / ERC-1271 verification. Every Giano `personal_sign` and `eth_sign` signature changes with this release; a verifier written for the old output must switch to standard verification.

  New export `toPersonalMessageBytes` (from `giano-wallet-core`, re-exported by `giano-wallet-kit`) returns the exact bytes these methods sign, so a consent screen can show the same payload.

  New `giano-wallet-kit` export `describePersonalMessage` returns what a consent screen should show for these methods. It returns the signed bytes as text only when they are valid UTF-8 with no hidden character (control, bidi, zero-width or other default-ignorable characters, or a leading BOM). Otherwise it returns hex, with `rawHex: true` so the screen can warn the user.

- 0d5331e: The wallet host now refuses any dApp request that would make the user's account call one of its own functions. Such a self-call can add or remove owners or upgrade the account, so only the wallet's own management view may build one. The check covers `eth_sendTransaction`, `eth_prepareUserOperation`, `eth_signUserOperation` and `eth_sendSignedUserOperation`, including calls inside `execute` and `executeBatch` callData. A value-only transfer to the account (no calldata) is still allowed, and so is a deploy-only user operation (callData `0x`). A dApp that wants the user to manage the wallet calls `giano_openWalletManagement`.

  The host also refuses, with error code 4100, a request it cannot check: `params` that is not an array, a transaction, call or user operation that is missing, null or not an object, a `to` or `data` that is not a string, or a user operation whose callData is not an `execute` or `executeBatch` call.

  The host runs the check before consent and again after consent, just before the provider runs the request. If no account exists at either point, the host refuses the request with error code 4900, the same code the provider gives. For `eth_signUserOperation`, the host refuses with 4100 a `sender` that is not the connected account, and fills in a missing one. The provider then refuses the request if its account changes before it signs.

  New export `checkSelfCall` returns whether a request is a self-call or cannot be checked, so a consent screen can block it as a second layer.

- ce6e605: Require a connection before a dApp can read or use the wallet account. Before, any origin in `allowedDappOrigins` could open the popup and call `giano_restoreAccount`, `eth_accounts` or `eth_prepareUserOperation` with no consent screen. It got the user's address, and `eth_prepareUserOperation` made the paymaster issue a signed authorisation and reserve tenant balance until the reservation expired.

  The `giano-wallet-kit` host now keeps a connection grant for each dApp origin in the wallet origin's `localStorage`, under its own key, so two popups cannot overwrite each other's change. It records the grant when the user approves `eth_requestAccounts` and the provider returns an account. If the storage refuses that write, the connect answers `-32603` and grants nothing. `wallet_revokePermissions` from that origin removes the grant, and answers `-32603` if the storage refuses the write. The host checks the grant again after the silent restore and after consent, so a revoke from another popup also stops a request that is already waiting. An origin with no grant gets `[]` from `eth_accounts` and EIP-1193 `4100`, with `data: { reason: "not-connected" }`, from every method that uses the account: `eth_sendTransaction`, `personal_sign`, `eth_sign`, `eth_signTypedData_v4`, `eth_signUserOperation`, `signed_eth_call`, `eth_prepareUserOperation` and `eth_sendSignedUserOperation`. The host checks the grant before it restores the account, so a refused origin never receives an `accountsChanged` event. The host also relays `accountsChanged` only to an origin that holds a grant, so signing in from the management view no longer sends the address to an origin that never connected. The event that a first connect emits is no longer relayed; the dApp reads the accounts from the `eth_requestAccounts` result. The host refuses `giano_restoreAccount` from an application with `4200`.

  A dApp that already connected before this release has no grant yet. Its next account request gets `4100`, and it must call `eth_requestAccounts` again once. The `giano-connector` provider now treats that marked `4100` like `4900`: it drops its cached session and emits `accountsChanged` with `[]` and `disconnect`, so the dApp shows the user as disconnected instead of connected with every action failing. Any other `4100`, such as a refused self-call or an ended wallet session, refuses only that request and leaves the dApp connected. `giano-wallet-transport` exports the marker as `NOT_CONNECTED_REASON` and the check as `isNotConnectedError`.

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

- Updated dependencies [fd2ef19]
- Updated dependencies [802f12f]
- Updated dependencies [2ab5e9b]
- Updated dependencies [7938cef]
- Updated dependencies [43a6ddc]
- Updated dependencies [af3fd88]
- Updated dependencies [8f28872]
- Updated dependencies [a8ceffb]
- Updated dependencies [1bc3447]
- Updated dependencies [68eadca]
- Updated dependencies [0d5331e]
- Updated dependencies [75a6c17]
- Updated dependencies [08bd62d]
- Updated dependencies [c59d890]
- Updated dependencies [4f5edcf]
- Updated dependencies [ce6e605]
- Updated dependencies [0ef6cf7]
  - @appliedblockchain/giano-contracts@7.0.0
  - @appliedblockchain/giano-wallet-core@7.0.0
  - @appliedblockchain/giano-wallet-transport@7.0.0
  - @appliedblockchain/giano-tx-describe@7.0.0

## 6.0.1

### Patch Changes

- Updated dependencies [67e7522]
  - @appliedblockchain/giano-wallet-core@6.0.1
  - @appliedblockchain/giano-contracts@6.0.1
  - @appliedblockchain/giano-wallet-transport@6.0.1
  - @appliedblockchain/giano-tx-describe@6.0.1

## 6.0.0

### Minor Changes

- fc4164a: Add an optional wallet-owned passkeyDevicePreference setting to suggest mobile authentication through WebAuthn hybrid hints. Default browser choice, credential eligibility, user verification, and explicit enrollment behavior are preserved.

### Patch Changes

- Updated dependencies [fc4164a]
- Updated dependencies [4c85f2e]
- Updated dependencies [4c85f2e]
  - @appliedblockchain/giano-wallet-core@6.0.0
  - @appliedblockchain/giano-tx-describe@6.0.0
  - @appliedblockchain/giano-wallet-transport@6.0.0
  - @appliedblockchain/giano-contracts@6.0.0

## 5.0.0

### Patch Changes

- Updated dependencies [95a40c2]
- Updated dependencies [00f0c39]
- Updated dependencies [544ac79]
- Updated dependencies [b448e54]
- Updated dependencies [eb8a25f]
  - @appliedblockchain/giano-contracts@5.0.0
  - @appliedblockchain/giano-wallet-core@5.0.0
  - @appliedblockchain/giano-tx-describe@5.0.0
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
- Updated dependencies [bc75e86]
- Updated dependencies [762221a]
- Updated dependencies [bb23680]
  - @appliedblockchain/giano-contracts@4.0.0
  - @appliedblockchain/giano-wallet-core@4.0.0
  - @appliedblockchain/giano-wallet-transport@4.0.0
  - @appliedblockchain/giano-tx-describe@4.0.0

## 3.1.1

### Patch Changes

- Updated dependencies [cea82f2]
  - @appliedblockchain/giano-wallet-core@3.1.1
  - @appliedblockchain/giano-contracts@3.1.1
  - @appliedblockchain/giano-wallet-transport@3.1.1
  - @appliedblockchain/giano-tx-describe@3.1.1

## 3.1.0

### Patch Changes

- Updated dependencies [344a793]
  - @appliedblockchain/giano-contracts@3.1.0
  - @appliedblockchain/giano-wallet-core@3.1.0
  - @appliedblockchain/giano-wallet-transport@3.1.0
  - @appliedblockchain/giano-tx-describe@3.1.0

## 3.0.0

### Major Changes

- 6552edc: A wallet origin no longer needs a route to a node or a bundler: a chain entry needs only its
  `chainId`. `rpcUrl` defaults to wallet-api's read relay, `${walletApiUrl}/v1/rpc/${chainId}`
  (tenant-bound, read-only allowlist), and `bundlerUrl` to wallet-api's bundler relay,
  `${walletApiUrl}/v1/bundler/${chainId}` — the ERC-4337 surface viem's bundler client speaks, behind
  the session, with `eth_sendUserOperation` going through the same policy, audit and idempotency
  pipeline as `POST /v1/userops`. Explicit `rpcUrl` / `bundlerUrl` still dial a node or bundler directly.

  **Breaking:** `bundlerOptions` takes the session-token getter as a required fifth argument, and the
  new `sessionHttp` transport attaches the wallet-api session bearer to every bundler call. Both
  relays require wallet-api at or above the version that ships them.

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

- 42753c8: New package: the wallet SDK ("the kit") — the framework-agnostic orchestration a Giano wallet
  origin is built from (WALLET-SDK-REQUIREMENTS.md). One package now holds what wallet-web and the
  BYO reference each re-implemented by hand: config validation, the per-chain runtimes (fee-before-
  paymaster, sponsorship pre-flight, one shared wallet-api injection), the transport host with its
  single-slot consent gate, and the headless wallet-management controller (chain-before-registry,
  per-chain index re-reads, fingerprint recompute, the last-owner guard). A React adapter ships
  behind `@appliedblockchain/giano-wallet-kit/react`; the core is framework-free. Both Giano wallet
  UIs now build on it (WK-30, WK-31).

### Patch Changes

- b6a635f: Pin Giano siblings exactly in published tarballs. Inter-package dependencies move from `workspace:^`
  to `workspace:*`, which pnpm rewrites at pack time to the sibling's exact version rather than a
  caret range — so installing one of the six installs that release, not a resolution across two.
- 5b8b279: Verify paymaster sponsorship signatures using ECDSA recovery without inspecting or calling the signer during ERC-4337 validation. ERC-1271 sponsorship signers are no longer supported; existing contract signers must be replaced with ECDSA keys.

  Fix the raw prepare/sign/send user-operation flow across wallet popups, require consent for raw signing and authenticated reads, and preserve RainbowKit wallet metadata.

- Updated dependencies [ca66fdc]
- Updated dependencies [b6a635f]
- Updated dependencies
- Updated dependencies [42753c8]
- Updated dependencies [42753c8]
- Updated dependencies [42753c8]
- Updated dependencies [5b8b279]
- Updated dependencies [62a5d2c]
- Updated dependencies [fcd51ea]
- Updated dependencies [42753c8]
- Updated dependencies [42753c8]
  - @appliedblockchain/giano-wallet-core@3.0.0
  - @appliedblockchain/giano-contracts@3.0.0
  - @appliedblockchain/giano-tx-describe@3.0.0
  - @appliedblockchain/giano-wallet-transport@3.0.0
