---
"@appliedblockchain/giano-wallet-transport": major
"@appliedblockchain/giano-wallet-core": major
"@appliedblockchain/giano-connector": major
"@appliedblockchain/giano-wallet-kit": major
"@appliedblockchain/giano-paymaster-sdk": major
"@appliedblockchain/giano-contracts": major
---

The breaking refactorings of the codebase survey. A wallet built on this release needs a wallet-api of this release: upgrade wallet-api, then the wallet UI, then applications.

**wallet-transport**
- The custom RPC methods are `giano_signedCall`, `giano_prepareUserOperation`, `giano_signUserOperation`, `giano_sendSignedUserOperation` and `giano_waitForUserOperationReceipt`. The wallet still accepts the former names (`signed_eth_call`, `eth_prepareUserOperation`, `eth_signUserOperation`, `eth_sendSignedUserOperation`, `waitForUserOperationReceipt`) for this major.
- The handshake has no `capabilities` field, and the host answers a protocol version mismatch with a `protocol-version` nack. The protocol version is unchanged.

**connector**
- Sends the `giano_*` method names only. The `sdkVersion` option is removed: the connector reports its package version.
- No longer reads a session stored under the legacy `giano:sdk:session` key; such a user connects once more.
- `SendTransactionFnParams` is removed.

**wallet-core**
- `createGianoProvider` takes `chains: [{ chain, transport, bundler, factoryAddress }]` in place of the `transports`, `bundlers` and `factoryAddresses` maps, checks it at construction and returns the provider itself.
- `GianoProviderInjection` no longer has `onCredentialKey`, `decodeUserId`, `getNameForWallet`, `submitUserOperation` or `setConnectChoice`, and `onCredentialCreated` returns nothing. The provider submits through its bundler client.
- The provider refuses a method it does not know with `4200` instead of forwarding it to the chain RPC.
- Every wallet-api failure is a `WalletApiError` with a `code`; `WalletManagementApiError` and `SponsorshipRefusedError` extend it.
- The package exports a curated list of names. `ChainType.HARDHAT` and names tagged internal are no longer exported.

**wallet-kit**
- `createWalletHost` requires `screens`, the request kinds the UI renders, and refuses a request whose screen is not declared. `nameNewPasskeys`, `accountSelection` and `pendingMembers` are removed: declare the `created`, `account-mismatch` and `pending-members` screens.
- `PendingRequest` is a union on `kind` with a typed payload and per-kind actions; notices have `close`.
- Every management flow step has `dismiss()`; `cancel`, the leaving `back` and `controller.dismissFlow()` are removed. Error and done steps have one shape each, and the flow is `state.flow`.
- `loadWalletConfig` accepts `{ chains: [...] }` only.
- `signInWithExistingPasskey` on the controller and the third parameter of `passkeyName` are removed.
- Pairing links and the host's invite links honour `walletOrigin`.

**paymaster-sdk**
- `getImplementation(options)` returns `{ address, source, code? }` and replaces `readImplementationSlot`, `readImplementationWithSource` and `getImplementationCode`. An empty slot is the zero address. `getTenantIds` is removed.
- `listTenants` rebuilds the roster from logs only when the paymaster has no on-chain roster, and throws on any other failure.
- `giano-paymaster`: a write needs `--yes` (`--json` no longer confirms); `stake show|add`, `treasury show|withdraw`, `set-fee default|tenant|clear`; unknown flags are refused; the env names are `PAYMASTER_PRIVATE_KEY`, `SPONSORSHIP_PAYMASTER_ADDRESS`, `PAYMASTER_TIMELOCK` and `PAYMASTER_TIMELOCK_DELAYS`.
- The package exports a curated list of names.

**contracts**
- The package exports a curated list of names, with the subpaths `./abis`, `./addresses`, `./chains` and `./timelock`. `backendChainDescriptorSchema` is removed.
- No contract source, bytecode, ABI or address changes.
