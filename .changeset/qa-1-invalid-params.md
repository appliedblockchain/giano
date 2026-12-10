---
"@appliedblockchain/giano-wallet-transport": minor
"@appliedblockchain/giano-connector": patch
"@appliedblockchain/giano-wallet-kit": minor
---

Malformed requests are refused as invalid params (QA-1 bugs 1 and 2). An `eth_sendTransaction` whose `to` is not a 20-byte hex address or whose `data` is not hex, and a `signed_eth_call` without `to` or `data`, are refused with JSON-RPC -32602: by the connector before the popup opens, and by the wallet host before consent. They no longer reach a review screen that showed them as a temporary sponsorship outage. wallet-transport exports `invalidParamsReason` and `RPC_ERRORS.INVALID_PARAMS`. The kit's sponsorship pre-flight has a new `invalid` state for a transaction that cannot be encoded, kept apart from `unavailable` (an outage worth retrying).
