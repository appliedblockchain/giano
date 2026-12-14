---
"@appliedblockchain/giano-wallet-core": minor
---

The provider answers `wallet_sendCalls` (EIP-5792 2.0.0): an application's batch of calls becomes one user operation.

- New provider method `wallet_sendCalls`. Every call of the request is submitted, in the order given, as one `executeBatch` user operation: one signature, one passkey prompt, all calls or none. It answers `{ id }`, where `id` is the user operation's hash. It uses the same submission path as `eth_sendTransaction`, so fees, the paymaster hooks and `injection.submitUserOperation` behave as they do there.
- New export `checkSendCallsRequest(params, { chainId, account })`. It returns the request's calls as `{ to, value, data }` and throws `SendCallsRequestError` with the EIP-5792 code for the first thing wrong:
  - `-32602`: the wrong shape, a `version` other than `2.0.0`, a batch with no call, a call with no `to` (a contract creation), or an `id` chosen by the application;
  - `5710`: a `chainId` other than the provider's chain;
  - `4100`: a `from` other than the connected account;
  - `5740`: more than `MAX_BATCH_CALLS` (10) calls;
  - `5700`: a capability, on the request or on a call, that is not marked `optional`. This includes `paymasterService`: the tenant's sponsorship rules decide who pays, not the application. An optional capability is ignored.
- New exports `SendCallsRequestError`, `SEND_CALLS_ERRORS`, `SEND_CALLS_VERSION`, `MAX_BATCH_CALLS`, and the types `SendCallsRequest`, `SendCallsRequestCall`, `SendCallsCapability`, `SendCallsCall`, `SendCallsResponse` and `SendCallsErrorCode`.

`atomicRequired` may be true or false: every batch is atomic.
