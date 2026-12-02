---
"@appliedblockchain/giano-wallet-core": minor
---

The wallet-api injection no longer sends the authenticator's name as the new passkey's label at registration. That name is for the passkey picker (the brand and the day), not a label for the user. Until the user names a passkey, a wallet shows it by the device and browser it was added from, the same way as a passkey added from another device. This changes what the public `credentialName` option does: it now reaches the authenticator's picker only. An integrator who passes `credentialName: "Work wallet"` gets a passkey with no name in wallet-api's registry; to label it, rename the credential after registration (`PATCH /v1/me/credentials/:id`).
