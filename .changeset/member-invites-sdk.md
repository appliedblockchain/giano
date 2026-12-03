---
"@appliedblockchain/giano-wallet-core": minor
"@appliedblockchain/giano-wallet-kit": minor
"@appliedblockchain/giano-connector": minor
---

Member invites, security level 1 for adding a passkey (PS-3), for tenants a platform admin opts in.

- **connector:** `provider.inviteMember({ label })` (or the `giano_inviteMember` request) asks the wallet's signed-in admin to invite a member and resolves with `{ inviteUrl, expiresAt }`, the link the application sends the member. It rejects with 4200 (`data.reason: "invites-not-enabled"`) when the tenant does not allow invites, and with -32602 for a label that is not 1 to 120 characters of text without control or formatting characters.
- **wallet-kit:** the host turns `giano_inviteMember` into an `invite` consent request. The management controller lists the admin's `pendingInvites` and adds `createInvite`, `startApproveInvite`, `cancelInvite` and `joinFromInvite`, with the `invite` and `join` flows. New helpers: `inviteUrl`, `inviteTokenFromUrl`, `INVITE_APPROVAL_WARNING` and `INVITES_NOT_ENABLED_REASON`. The join flow waits for approval, and marks the device once approved, only on the device that set up the passkey (recorded by the token's hash); elsewhere a used link is an error (`invite-already-used`). Approval reads the invite again before anything is signed, and a wallet must render the new `invite` `preparing` step. Release a wallet origin with the invite and join screens together with this version: without them, `inviteMember` waits on a blank consent screen.
- **wallet-core:** the management API adds `openInvite`, `listInvites` and `inviteStatus`. `claimPendingAddition` and `fillPendingAddition` also take `{ inviteToken }`, and `depositPasskeyIntoPendingAddition` takes `inviteToken` in place of `claimCode`. `me()` reports the tenant's `memberInvites` switch.
