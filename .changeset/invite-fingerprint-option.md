---
"@appliedblockchain/giano-wallet-kit": minor
"@appliedblockchain/giano-wallet-core": minor
---

A tenant can skip the fingerprint check on member invites. It stays on unless a Giano platform admin turns it off.

- **Wallet kit:** the review of a member (`invite`, step `confirm`) and the member's waiting step (`join`, step `waiting`) have `fingerprintCheck`. When it is false, do not show the fingerprint. The review's `warning` is then `INVITE_APPROVAL_WARNING_NO_FINGERPRINT`, which still says that approving gives full control. Adding a device in real time keeps its comparison.
- **Wallet core:** `TenantCapabilities.memberInvites` has an optional `fingerprintCheck`, and `readInvite(token)` gives an invite's state with it. A wallet-api that does not send it means the check is on.
