---
"@appliedblockchain/giano-connector": minor
"@appliedblockchain/giano-wallet-kit": minor
"@appliedblockchain/giano-wallet-core": minor
---

An application can end the Giano session on its own sign-out, so the next person on a shared browser is asked to sign in.

- **Connector:** `provider.signOut()` disconnects the application and ends the wallet session on this browser. It opens no popup, needs no user gesture and survives a redirect. It resolves with `{ ended }`, false when the end of the session could not be confirmed. `disconnect()` keeps the wallet session, as before. Applications that share the wallet share the session, so it ends for all of them.
- **Wallet kit:** the host answers `giano_getSignOutHandle` to a connected application, with a value that can end the current session and do nothing else. Before a connect, it checks a stored session with wallet-api also without `accountSelection`, so a session that has ended is no longer offered.
- **Wallet core:** `WalletApiInjection` has `getSignOutHandle()`.

Deploy wallet-api and the wallet first. With an older one, `signOut()` disconnects the application and resolves with `ended: false`.
