---
"@appliedblockchain/giano-wallet-kit": minor
---

Management flows (QA-1):

- The new device's `claim` flow now waits for the authorising device's decision after the deposit and ends in a new `approved`, `declined` or `expired` step, so a declined addition is no longer left unsaid on the joining device. It polls the claim endpoint with the claim code, backing off like the invite join.
- A dismissed passkey prompt is reported as `cancelled` in the claim and join flows, also when ox wraps the browser's `NotAllowedError` (for instance in `Registration.CreateFailedError`), instead of as a network failure.
- A claim that failed on an unknown code (a likely typo) or a cancelled prompt keeps the code when the user goes back to edit it.
- The second-device `confirm-fingerprint` step has an optional `cancel()`: it declines the slot as `cancelled`, which is not recorded as a fingerprint mismatch.
