---
"@appliedblockchain/giano-wallet-kit": patch
---

The host limits how often a connected application prepares user operations, and refuses typed data it cannot show.

- `eth_prepareUserOperation` needs no consent, and each call makes the sponsorship service sign an authorisation and hold a reservation for the account. The host now serves at most 8 per origin and account in any 5 minutes, counted in the wallet origin's storage so that reopening the popup does not reset it, and answers the next one with `-32005` (`data.reason: "prepare-limit"`, `data.retryAfterMs`). A flow that prepares once per operation the user then signs is not affected.
- `eth_signTypedData_v4` is refused with `-32602` before consent when the typed data cannot be shown as what the signature covers (unparseable, no declared primary type, a value its type cannot encode as shown). The stock screen already refused to sign these; a wallet with its own screen no longer receives them. Typed data sent as an object, BigInts included, is accepted as before.
