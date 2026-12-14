---
"@appliedblockchain/giano-wallet-core": minor
"@appliedblockchain/giano-wallet-kit": minor
---

A connect can use another passkey than the session's (QA-1 bug 6). On a device that holds passkeys for two wallets, connect used to land on the last signed-in wallet with no way to choose. The kit's connect offer under a session now has an alternative, `other-passkey`, and the wallet-core connect choice `other-passkey` makes the browser list every passkey the device holds for the wallet origin; the sign-in replaces the session. The account connected until then stays until the new one connects: a cancelled passkey prompt or a failed sign-in leaves it, and its cached signatures, as they were.

When the new passkey signs in but its wallet cannot connect (it is not an owner on the session's chain, say), the previous session and external user id are put back and the new session is revoked, so the session never names a wallet other than the connected account. `GianoProviderInjection` gains an optional `snapshotSession()` hook for this; the wallet-api injection implements it.

Connection grants are now tied to the wallet in use (its external user id). After a sign-in with another passkey, every application connected to the previous wallet gets `[]` from `eth_accounts` and must connect again, instead of being handed the new wallet's address. Grants saved by an earlier release name no wallet and are not honoured, so each application connects once more after the upgrade.
