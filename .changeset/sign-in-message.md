---
"@appliedblockchain/giano-wallet-kit": minor
---

New `describeSignInMessage`, which tells a sign screen how to show a Sign-In with Ethereum (EIP-4361) message. It parses the message strictly and compares its domain, address and chain with the request. The result is the text to show when they match, the list of differences when they do not, or `other` for a message to show in full.
