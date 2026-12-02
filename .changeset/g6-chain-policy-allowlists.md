---
"@appliedblockchain/giano-contracts": minor
---

`chainPolicySchema` (a chain document's `walletApi.policy`) accepts `"any"` for `allowedTargets` and `allowedPaymasters`, so allowing any address is a recorded choice, and three new gas caps: `maxPreVerificationGas`, `maxPaymasterVerificationGas` and `maxPaymasterPostOpGas` (G6), each a positive decimal integer (a cap of 0 would refuse every operation); `maxPaymasterPostOpGas` must also be at least `PAYMASTER_MIN_POST_OP_GAS_LIMIT` (100,000), because a lower cap refuses every sponsored operation. An empty list is still accepted and still means any address.

Type change: `ChainPolicy['allowedTargets']` and `ChainPolicy['allowedPaymasters']` are now `"any" | Address[]` instead of `Address[]`. Code that reads them as arrays (for example, calls `.map` on them) must handle `"any"` first.
