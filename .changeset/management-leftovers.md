---
"@appliedblockchain/giano-wallet-core": patch
"@appliedblockchain/giano-wallet-kit": minor
---

Wallet management reports what really happened, and stops before a passkey prompt that could not succeed.

- wallet-kit: a chain that cannot be read fails the owner change instead of being skipped as "not deployed", so the change is not reported complete. `WalletRuntime.isAccountDeployed` resolves `null` when the chain cannot be read.
- wallet-kit: when the owner is added on-chain but wallet-api fails to record the new passkey, the add flow's `done` step has `saveFailed` and `retrySave`, and `ok` is false until it is saved. One retry runs at a time (`retrying`), and a retry refused as `pending-consumed` counts as saved, since an earlier attempt saved the passkey and its answer was lost.
- wallet-kit: a wallet deployed nowhere yet lists its own passkey as its owner, not as "not an owner"; when the chain that may hold the wallet cannot be read, the view is `unreadable`.
- wallet-kit: removing the passkey in use ends the session here even if wallet-api cannot confirm it.
- wallet-kit: a change stops before any passkey prompt when sponsorship cannot be checked, or when this device cannot load the wallet's account, which says to sign in again. A session that ended there signs the user out. An address that is already an owner on every chain where the account is deployed is refused at input (`already-owner`); an owner on some chains only can be added to the others, and the chains that list it are skipped.
- wallet-kit: a cancelled or abandoned pending addition is declined as `cancelled`, apart from a refused fingerprint, so only the latter is alertable (WM-52). `rename` resolves whether it was saved. A settled slot stops the poll. Only wallet-api's refusal of the session signs the user out; a session replaced by a sign-in while a load was in flight does not.
- wallet-core: `declinePendingAddition(id, reason?)` sends the reason.
