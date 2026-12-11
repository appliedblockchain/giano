---
"@appliedblockchain/giano-wallet-core": minor
"@appliedblockchain/giano-wallet-kit": minor
---

A connect can use another passkey than the session's (QA-1 bug 6). On a device that holds passkeys for two wallets, connect used to land on the last signed-in wallet with no way to choose. The kit's connect offer under a session now has an alternative, `other-passkey`, and the wallet-core connect choice `other-passkey` makes the browser list every passkey the device holds for the wallet origin; the sign-in replaces the session. The account connected until then stays until the new one connects: a cancelled passkey prompt or a failed sign-in leaves it, and its cached signatures, as they were.
