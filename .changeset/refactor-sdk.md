---
"@appliedblockchain/giano-wallet-transport": minor
"@appliedblockchain/giano-wallet-core": minor
"@appliedblockchain/giano-connector": patch
"@appliedblockchain/giano-wallet-kit": patch
---

wallet-transport exports one table of the wallet's RPC methods (`WALLET_METHOD_TABLE` and the sets derived from it), which the connector and wallet-kit now use in place of their own lists. wallet-core exports `GianoNotConnectedError`, `GianoAddressMismatchError` and `GianoChainMismatchError`, thrown by the provider with the same messages as before; its error classes now carry a literal `name`. The rest is internal restructuring with no change in behaviour.
