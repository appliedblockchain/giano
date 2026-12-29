---
"@appliedblockchain/giano-wallet-kit": patch
---

The transaction describer no longer shows a token symbol that could mislead. A token contract can answer anything for `symbol()`, and the symbol goes into the sentence the user reads before approving. A symbol with a space, a line break, a hidden or reordering character, or more than 32 characters is now treated as unresolved: the amount is shown unscaled beside the token's address, with the `token-unresolved` warning, as when the token cannot be read. Ordinary symbols are shown as before.
