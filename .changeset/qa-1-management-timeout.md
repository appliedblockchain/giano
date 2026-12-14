---
"@appliedblockchain/giano-wallet-transport": minor
"@appliedblockchain/giano-connector": patch
---

`openWalletManagement()` no longer times out (QA-1 bug 7). The transport's 5-minute request timeout reported `REQUEST_TIMEOUT` for a management session that took longer, such as adding a device, while the change went through. `TransportClient.request` takes an optional `{ timeoutMs }`, where `null` sets no timeout; closing the popup still ends the request.
