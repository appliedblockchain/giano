## Why

An admin approves a member's passkey in Manage, below the list of owners. An application that tells its admin "a member is
waiting" can only open the whole management screen, and the admin has to find the member there. Ticket G67.

## What Changes

- A new wallet request, `giano_reviewPendingMembers`, opens only the members waiting for approval. The connector has it as
  `reviewPendingMembers()`.
- One member waiting opens their review at once. Several show a list with a Review button each. None says that no one is
  waiting. Invites no one has used are not shown.
- A signed-out admin signs in first, then sees the same screen.
- The request takes no parameters and returns nothing, as the management interface does.

## Capabilities

### Modified Capabilities

- `wallet-member-invites`: an application can open the pending members.

## Impact

- `packages/connector`: `reviewPendingMembers()`. `packages/wallet-kit`: the host option `pendingMembers`, the request kind
  `pending-members`, and `pendingInvitesKnown` in the management state.
- `services/wallet-web`: the new screen. The flow screens and the row of a pending member move out of `Manage.tsx`, so that
  both screens share them.
- No change to wallet-api or to `giano_openWalletManagement`.
