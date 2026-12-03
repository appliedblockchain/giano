---
"@appliedblockchain/giano-wallet-core": minor
"@appliedblockchain/giano-wallet-kit": major
---

The wallet can tell passkeys apart by the device and browser they were added from, and the wallet origin has one sign-in.

- wallet-core: `PasskeyAddedFrom` (`{ device, browser }`), optional on `RegistryCredential` and on `PendingAddition`, as wallet-api now reports it. The provider gains the internal `giano_clearAccount`, which drops its in-memory account with no event; the wallet host refuses it from an application.
- wallet-kit: `OwnerRow.addedFrom`, and `addedFrom` on the add flow's `confirm-fingerprint` step, so a wallet can show where a new passkey was reported to be created before the user signs for it.
- wallet-kit, **breaking change** (hence the major version): the management controller's `signIn` is now a discoverable sign-in with a passkey the device already holds, and no longer creates a passkey and a wallet when there is none. Use the new `createWallet()` for that, and offer it next to sign-in. `signInWithExistingPasskey` is a deprecated alias of `signIn`.
- wallet-kit: a sign-in, a logout and a session ended by wallet-api drop every runtime's cached account, and an owner change checks the provider holds the account of the signed-in wallet before it signs, restoring it from the session otherwise.
