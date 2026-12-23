---
"@appliedblockchain/giano-wallet-core": patch
---

The error `createWalletApiInjection` throws when wallet-api refuses a request now carries the HTTP `status` next to its `code`, so a wallet can tell an outage or a rate limit from a refusal. Its message and `code` do not change.
