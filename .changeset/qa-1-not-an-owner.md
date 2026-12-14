---
"@appliedblockchain/giano-wallet-transport": minor
"@appliedblockchain/giano-wallet-kit": minor
---

A passkey that is not an owner of the wallet on the session's chain is no longer refused silently (QA-1 bug 5). This happens to a passkey or member added while the wallet was not deployed on that chain. The wallet tells the user why on its own screen, and the application then gets EIP-1193 4100 with `data.reason: "not-an-owner-on-chain"` (`NOT_AN_OWNER_REASON`, exported by wallet-transport) instead of a generic -32603. The kit adds a `refusal` kind of pending request (params: `RefusalNotice`), which a wallet UI shows and closes with `approve()` or `reject()`. `toRpcError` also maps a passkey prompt cancelled under an ox wrapper to 4001.

**A wallet UI must handle the new `refusal` kind.** A UI that branches on `pending.kind` with a chain of `if`s still compiles, and the refusal then falls through to its last branch: a signature screen, in the pattern `specs/INTEGRATION.md` used to show. Add a `refusal` branch that shows the reason with one close button, or switch over `pending.kind` exhaustively so a later kind fails to compile.

The refusal also reaches the application when the user closes the wallet window instead of pressing Close, and when the request times out while the screen is up: the wallet announces the error to the application before it shows the screen (the reserved event `PENDING_ERROR_EVENT`, `giano:pending-error`, from `RequestContext.announceError`), and the application settles the request with it, EIP-1193 4100 with `data.reason: "not-an-owner-on-chain"`, in place of `POPUP_CLOSED` or `REQUEST_TIMEOUT`. A client that does not know the event ignores it.
