---
"@appliedblockchain/giano-wallet-transport": minor
"@appliedblockchain/giano-wallet-kit": minor
---

A passkey that is not an owner of the wallet on the session's chain is no longer refused silently (QA-1 bug 5). This happens to a passkey or member added while the wallet was not deployed on that chain. The wallet tells the user why on its own screen, and the application then gets EIP-1193 4100 with `data.reason: "not-an-owner-on-chain"` (`NOT_AN_OWNER_REASON`, exported by wallet-transport) instead of a generic -32603. The kit adds a `refusal` kind of pending request (params: `RefusalNotice`), which a wallet UI shows and closes with `approve()` or `reject()`. `toRpcError` also maps a passkey prompt cancelled under an ox wrapper to 4001.
