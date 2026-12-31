---
"@appliedblockchain/giano-connector": patch
---

`wallet_revokePermissions`, which wagmi's `disconnect` sends, now asks the wallet to forget the application's connection before it disconnects the application. Until now the connector answered it alone, and the wallet kept the connection the user had approved for the origin.

- **Popup:** the request opens the wallet popup for a moment, so call it from a user gesture. A provider with no connected account opens none.
- **Best effort:** the application is disconnected and the request resolves with `null` also when the browser blocks the popup, the wallet does not answer within 10 seconds or it answers with an error. The connector then warns in the console and the wallet keeps the connection.
- **Events:** the application gets one `disconnect` event, when the request resolves.
- **Several chains:** the wallet keeps one connection for an origin. With a provider for each chain, a revoke through one ends it for all: the others drop their account at their next wallet request.

`provider.disconnect()` and `provider.signOut()` are unchanged: both are local and open no popup. The user stays signed in to the wallet in every case.
