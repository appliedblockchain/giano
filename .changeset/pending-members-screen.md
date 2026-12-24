---
"@appliedblockchain/giano-connector": minor
"@appliedblockchain/giano-wallet-kit": minor
---

An application can take its admin straight to the members waiting for approval.

- **Connector:** `reviewPendingMembers()` opens only the pending members (`giano_reviewPendingMembers`). It takes nothing and resolves with nothing, like `openWalletManagement()`. It rejects with `4200` when the wallet has no such screen.
- **Wallet kit:** the host option `pendingMembers` (also on `WalletHostProvider`), off by default, serves that request. A wallet that enables it must render the new request kind `pending-members`. The management state has `pendingInvitesKnown`, false when the invites could not be read.
