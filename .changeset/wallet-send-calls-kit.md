---
"@appliedblockchain/giano-wallet-kit": minor
---

The wallet origin accepts `wallet_sendCalls` (EIP-5792): an application's batch of calls gets one consent, one passkey prompt and one user operation.

- The host treats `wallet_sendCalls` as a `transaction` consent. It needs the origin's connection grant, restores a lost account without a prompt, and refuses a batch in which any call targets the account itself with calldata, before consent and again after it.
- The host checks a batch before it raises consent, and refuses it with the EIP-5792 code: `5710` for another chain, `4100` for a `from` other than the connected account, `5740` for more than 10 calls, `5700` for a capability not marked `optional` (including `paymasterService`), and `-32602` for a malformed request, a `version` other than `2.0.0`, a batch with no call, a call with no `to`, or an `id` chosen by the application.
- An `eth_sendTransaction` whose `value` is not a number, or is negative, is refused with `-32602` before consent. It was shown to the user for approval, and the provider then failed to submit it.
- `PendingRequest` has a new field `calls` (new type `RequestCall`) on every `transaction` request: one entry for `eth_sendTransaction`, every call for `wallet_sendCalls`. `params` is unchanged. An approved batch is forwarded to the provider with exactly these calls, bound to the account they were checked against.
- `WalletRuntime.describeCalls(calls)`: one description per call, in order, each as `describeTransaction` describes it alone. It fetches the tenant's mappings at most once for the batch and never rejects.
- `WalletRuntime.checkSponsorship` also accepts an array of calls. It asks the sponsorship service once, about the `executeBatch` callData the provider will submit.
- `checkSelfCall` reads the calls of a `wallet_sendCalls` request.

A wallet UI built on the kit must render `calls` for a batch to be readable: a view that reads only `params[0]` as a transaction shows nothing useful for `wallet_sendCalls`. See `specs/WALLET-SDK-SPECS.md` §3.1, §4 and §6.
