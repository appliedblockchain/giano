---
"@appliedblockchain/giano-connector": minor
"@appliedblockchain/giano-wallet-kit": minor
"@appliedblockchain/giano-wallet-core": minor
"@appliedblockchain/giano-wallet-transport": minor
---

An application can name a new passkey after its user, and no new passkey is named after a wallet address.

- **Connector:** `createGianoWalletProvider` takes `passkeyUserName`, a string or a function read at each connect, such as the user's email. A passkey the connect creates is named `<brand> · <name>` in the user's password manager. An invalid name (not 1 to 120 characters, or with control, formatting or line separator characters) is left out with a console warning, and the connect continues.
- **Wallet kit:** the host option `appPasskeyNames` (also on `WalletHostProvider`), off by default, accepts that name. A wallet that enables it must show the new `connect.newPasskeyName` on its connect screen.
- **Wallet kit:** `passkeyName(brand, name?)` takes the user's name where it took a wallet address. An address now gives the brand alone. A first passkey is no longer renamed after its wallet's address, a passkey added from Manage or by a claim is named after the brand alone, and one created from a member invite is named `<brand> · <invite label>`. Existing passkeys keep their names.
- **Wallet core:** the provider's `request` takes `{ passkeyName }` as a second argument for `eth_requestAccounts`, for a wallet to name the passkey of that one connect. A name in the params is ignored. The `userName` function of `depositPasskeyIntoPendingAddition` also receives the invite's label.
- **Wallet transport:** exports `displayNameOf`, the check that invite labels and passkey names share.
