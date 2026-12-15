---
"@appliedblockchain/giano-wallet-transport": patch
"@appliedblockchain/giano-wallet-core": patch
"@appliedblockchain/giano-wallet-kit": minor
"@appliedblockchain/giano-tx-describe": patch
---

Consent screens show what is actually signed, from the security review.

- `invalidParamsReason` refuses `personal_sign` and `eth_sign` unless the message is a string (`-32602`), and the provider's `toPersonalMessageBytes` throws on a non-string. A non-string message used to skip the hidden-character check and still be signed.
- `eth_signUserOperation` consent carries the calls the operation makes, decoded from its `callData` (new `userOperationCalls` in self-calls), so the user sees each target, value and data before the passkey prompt.
- New `describeTypedData` export: shows only the fields the EIP-712 signature covers (keys outside `types` are dropped), escapes hidden or reordering characters, and flags Permit-like payloads. `HIDDEN_CHARACTER` is now exported.
- tx-describe refuses calldata whose static arguments are not canonically ABI-encoded (`decode-failed`), so a bool, address, int or bytesN word cannot display a different value than a strict contract acts on.
- tx-describe suppresses the native Value row only when a rendered amount field shows the same value. A mapping that lists `@.value` without rendering it as an amount no longer hides the ETH being sent.
