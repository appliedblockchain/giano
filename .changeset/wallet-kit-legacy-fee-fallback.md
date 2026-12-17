---
"@appliedblockchain/giano-wallet-kit": patch
---

On a chain without EIP-1559 fees, the wallet runtime now prices user operations with `maxFeePerGas` and `maxPriorityFeePerGas` both at the chain's gas price, as `giano-wallet-core` already does. It used to set `maxFeePerGas` to twice the gas price, which the Giano bundler now refuses on such chains: it sends a legacy transaction at `maxFeePerGas`, and the EntryPoint reimburses that in full only when the two fees are equal.
