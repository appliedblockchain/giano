---
"@appliedblockchain/giano-wallet-core": patch
---

`createGianoProvider` without `estimateFeesPerGas` now reads fees from the current chain (its EIP-1559 estimate, or `eth_gasPrice` as both fee fields on a chain without one, so the EntryPoint pays back what the bundler's legacy transaction costs) instead of a fixed 200 gwei / 2 gwei. The fixed figure was far above an L2's fees: it inflated the paymaster prefund and is refused by wallet-api's per-chain fee caps on OP Mainnet, Base and Base Sepolia. A request that carries both fee fields is no longer estimated at all, so it is not held up by a failed fee read. Any other failure of the fee read (a rate-limited or failed block read) is thrown, not priced at the gas price.
