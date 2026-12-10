---
"@appliedblockchain/giano-paymaster-sdk": minor
---

`GianoPaymasterClient` and `GianoTimelockClient` take an optional `writeGasLimit`: writes use that gas limit and are not simulated. For Silent Data, where role-gated simulations fail.
