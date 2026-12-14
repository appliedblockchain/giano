---
"@appliedblockchain/giano-connector": minor
---

The provider answers the EIP-5792 methods, so viem's and wagmi's `sendCalls`, `getCallsStatus`, `waitForCallsStatus` and `getCapabilities` work against Giano unchanged.

- `wallet_sendCalls` opens the wallet popup, like `eth_sendTransaction`, and closes it when the request settles. The user reviews every call on one screen and approves once. The answer is `{ id }`, where `id` is the user operation's hash. Needs a wallet origin on the same release: an older one answers "method not supported".
- `wallet_getCallsStatus([id])` is answered without a popup, with one read of wallet-api's public receipt route: `100` while there is no receipt, `200` when the operation succeeded, `500` when it reverted. The single receipt carries the bundle transaction's hash, block and gas used, the operation's own logs, and a `status` taken from the operation's success, not from the bundle transaction. The answer's `chainId` is the batch's own chain, from the route, so a batch sent through another chain's provider is not relabelled; a wallet-api that does not report it gets the provider's chain. An id that is not a 32-byte hash is refused with `5730`; a failed read is an error (`-32603`), never "pending".
- `wallet_getCapabilities` is answered without a popup or a session: `{ atomic: { status: "supported" } }` under the provider's chain id, and nothing for any other chain.
- `wallet_showCallsStatus` is refused with `4200`.
- The wagmi connector reports `{ atomic: { status: "supported" } }` for each account when wagmi connects with `withCapabilities`. It reported `{}`.
- New exports `GIANO_CAPABILITIES`, `GianoCallsStatus` and `GianoCallsReceipt`.

None of these methods reaches the chain's RPC node any more: before, they fell through to the read path. See `specs/INTEGRATION.md`, "Batches: several calls, one approval", for the batch limit (10 calls), the refusal codes, the `paymasterService` refusal and what to review in the sponsorship settings.
