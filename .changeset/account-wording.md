---
"@appliedblockchain/giano-wallet-kit": minor
---

Clearer wording and an optional error code for wallets built on the kit.

- The messages the kit writes for the user say "account" for the Smart Account and "external address" for an owner that is an Ethereum address, where they said "wallet" and "account". A wallet that shows these messages gets the new text. Error codes and refusal reasons do not change.
- An optional code now comes with each management message that is, or contains, raw text from a service, a network or the browser: `ManagementState.errorCode`, `code` on the `error` step of the add, address, remove, invite and repair flows, and `ChainProgress.code`. It is absent when the kit wrote the whole message for the user. The new code `sponsorship-unavailable` means that sponsorship could not be checked, so nothing was signed for that change or, in `ChainProgress`, on that network. A refusal of sponsorship gives its reason as the code. A failed `ChainProgress` with a `userOpHash` and a `code` was sent, but its confirmation could not be read.
- The default brand name is "Giano", not "Giano Wallet". A wallet that sets no brand name shows it, and a new passkey created with it is named after it. Existing passkeys keep their names.
