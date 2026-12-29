---
"@appliedblockchain/giano-wallet-kit": minor
"@appliedblockchain/giano-wallet-core": minor
---

Signing a user operation (`eth_signUserOperation`) shows and bounds its network fee. The application gets the signature and whoever bundles the operation is paid its fee, so an operation with harmless calls could still move the account's balance through its gas fields.

- **Wallet kit:** the `sign` request of a user operation carries `operation`: `{ maxCostWei, payer, paymaster?, factory? }` (type `RequestOperation`), read from the fields the signature covers. A wallet's own screen should show it beside `calls`. The host refuses the request before consent with `-32602` when a gas or fee field is malformed, or when the account pays and `maxFeePerGas` is more than 10 times the wallet's current fee estimate (a fee up to 1 gwei always passes) or the gas limits add up to more than 2 blocks of the chain. It answers `-32603` when the account pays and the chain cannot be read to check.
- **Wallet core:** the provider's `eth_signUserOperation` applies the same checks before it signs, for a wallet that calls the provider directly. New exports: `userOperationCost`, `checkUserOperationBounds`, `needsUserOperationBounds`, `UserOperationRequestError` and the three constants of the bounds.

An operation prepared by the wallet (`eth_prepareUserOperation`) and signed within minutes passes unchanged, and so does one a paymaster pays for. An application that prices an account-paid operation itself, far above the chain's fees, now gets `-32602`.
