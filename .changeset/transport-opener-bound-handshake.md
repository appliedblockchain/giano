---
"@appliedblockchain/giano-wallet-transport": patch
---

The wallet side of the popup transport accepts a handshake only from the window that opened the popup, and serves nothing when the wallet is framed.

- **Handshake:** `TransportHost` ignores a handshake whose source is not `window.opener`, even from an allowlisted origin. It sends no reply and the session stays open for the real opener. A wallet page with no opener accepts no handshake.
- **Framing:** `TransportHost.start()` logs a warning and does nothing when the wallet window is not the top-level window. It does not throw.

Nothing changes for an application that opens the wallet popup through the connector or `TransportClient`. Two setups stop connecting and end in `HANDSHAKE_TIMEOUT`: a wallet embedded in an iframe, which was never supported, and a `PopupManager` with a custom `parent` when the browser makes a window other than the one running `TransportClient` the popup's opener.
