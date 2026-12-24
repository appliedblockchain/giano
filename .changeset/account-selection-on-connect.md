---
"@appliedblockchain/giano-connector": minor
"@appliedblockchain/giano-wallet-kit": minor
"@appliedblockchain/giano-wallet-core": minor
"@appliedblockchain/giano-wallet-transport": minor
---

An application can guide its user to the right account on connect, and a new user can create their own account where someone else is signed in.

- **Connector:** `createGianoWalletProvider` takes `loginHint`, the wallet address the application expects, and `prompt`, `"create"` or `"select_account"`. Each is a value or a function read at each connect, and can be given with one request in its params. An invalid value is left out with a console warning, and the connect continues. They guide the user and decide nothing: check the returned address.
- **Wallet kit:** the host option `accountSelection` (also on `WalletHostProvider`), off by default, honours them. A wallet that enables it must render the new `connect.selection`, `approveNewAccount` and the request kind `account-mismatch`, which tells the user, before the application hears back, that the account is not the expected one.
- **Wallet core:** `connectChoice: "new"`, given with a connect, creates a new account also when a session is open. Before, the session won. The new account's session replaces it once its passkey is registered.
- **Wallet transport:** exports `loginHintOf` and `connectPromptOf`, the checks both sides share, and the type `ConnectPrompt`.
