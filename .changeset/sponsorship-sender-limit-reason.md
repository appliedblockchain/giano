---
"@appliedblockchain/giano-wallet-core": minor
---

New sponsorship refusal reason `sender-limit` (JSON-RPC code -32012, retryable). wallet-api refuses a sponsorship authorisation with it when the wallet already holds the most live authorisations one sender may hold against the tenant's balance on a chain. It clears as the wallet's pending operations land or their reservations expire. Before, this case was reported as `insufficient-balance`, which told the user the application had run out of fee credit.
