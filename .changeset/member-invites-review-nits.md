---
"@appliedblockchain/giano-wallet-kit": minor
---

Member invites, after review (PS-3):

- The `join` flow's `error` step has no `retry` when the answer is final: a link that is not valid (`invite-invalid`) or one someone else used (`invite-already-used`). `retry` is optional on that step now, so guard it before you call it.
- A reopened invite link shows who the invite is for again: the label is remembered with the device's record of the passkey it set up.
- Decline on an invite works only from the confirm screen. Once Approve was pressed, a Decline does nothing.
