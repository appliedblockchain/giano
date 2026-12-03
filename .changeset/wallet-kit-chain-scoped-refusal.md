---
"@appliedblockchain/giano-wallet-kit": patch
---

An owner change no longer stops at a sponsorship refusal: that chain is refused and the remaining chains are still asked and applied. Every refusal can differ between chains, because the tenant's sponsorship settings are stored per chain and its balance comes from each chain's ledger. When chains refuse for different reasons, the reported refusal is one about the tenant's settings over one about a paymaster that has not registered or has disabled the tenant. The `refused` management flow now carries the refusal's `ruleResults`. Adding a passkey or an address is refused before the ceremony only when every served chain refuses: a refusal on the first chain no longer blocks adding an owner on a later chain that sponsors it.
