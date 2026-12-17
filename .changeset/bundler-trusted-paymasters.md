---
"@appliedblockchain/giano-contracts": minor
---

The bundler section of a backend chain entry (`bundlerChainSectionSchema`) gains `trustedPaymasters`, a list of addresses that defaults to empty: the deployment's own paymasters, which giano-bundler never bans when an operation they sponsored reverts on chain. The entry's `sponsorshipPaymaster` is always trusted, so list only other paymasters the deployment runs.
