---
"@appliedblockchain/giano-contracts": minor
---

`GianoPaymaster` hardening from the security review.

- The sponsorship authorisation now binds the user operation's `initCode`: `SponsorshipAuthorisation` gains a `bytes32 initCodeHash` field (right after `nonce`), and `_authorisationDigest` hashes `keccak256(userOp.initCode)`. An authorisation can no longer be replayed with a different factory or factory data. This changes the EIP-712 typehash: the contract upgrade and the wallet-api release that signs the new struct must ship together, and authorisations signed before the upgrade but not yet submitted are refused afterwards.
- `setPenaltyBps` refuses values below `MIN_PENALTY_BPS` (1000, the EntryPoint's own 10% unused-gas penalty), and `setPostOpGasAllowance` refuses values outside `[MIN_POST_OP_GAS_ALLOWANCE, MAX_POST_OP_GAS_ALLOWANCE]` (20,000 to 200,000), so a parameter change can no longer make tenants be charged less than the deposit loses. New errors `PenaltyBpsTooLow` and `PostOpGasAllowanceOutOfRange`.
- Contracts release `v4` is cut (`releases/v4`, `release-fingerprints.ts`). It also freezes the contract changes merged since `v3`. Deterministic addresses are unchanged. The committed devnet states are regenerated from `v4`.
