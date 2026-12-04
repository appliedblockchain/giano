---
"@appliedblockchain/giano-wallet-kit": major
---

Member invites, after review (PS-3):

- **Breaking change** (hence the major version): the `join` flow's `error` step has `retry` only when a retry can help. It is absent for a final answer about the invite (`FINAL_JOIN_CODES`, now exported): a link that is not valid or unknown, one someone else used, an invite declined, expired or already approved, or invites turned off. `retry` is optional on that step, so an app that calls `flow.retry()` must check it first; a wallet can show "Try again" exactly when it is present.
- The device's record of an invite it joined is deleted once past its window when it is read, not only at the next write: it holds the invite's label, which can name a person.
- A reopened invite link shows who the invite is for again: the label is remembered with the device's record of the passkey it set up.
- Decline on an invite works only from the confirm screen. Once Approve was pressed, a Decline does nothing.
