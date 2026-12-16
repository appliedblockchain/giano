---
"@appliedblockchain/giano-wallet-transport": patch
"@appliedblockchain/giano-wallet-core": patch
"@appliedblockchain/giano-wallet-kit": minor
"@appliedblockchain/giano-tx-describe": patch
---

Consent screens show what is actually signed, from the security review.

- `invalidParamsReason` refuses `personal_sign` and `eth_sign` unless the message is a string (`-32602`), and the provider's `toPersonalMessageBytes` throws on a non-string. A non-string message used to skip the hidden-character check and still be signed.
- `eth_signUserOperation` consent carries the calls the operation makes, decoded from its `callData` (new `userOperationCalls` in self-calls), so the user sees each target, value and data before the passkey prompt. A user operation with more calls than a `wallet_sendCalls` batch takes (`MAX_BATCH_CALLS`) is refused (`-32602`) before consent.
- New `describeTypedData` export: shows only what the EIP-712 signature covers: the declarations of the types the domain and the message reach (so one value under two field types looks different), and their fields (unused types and keys outside `types` are dropped), escapes hidden or reordering characters, and flags Permit-like payloads. It takes the default domain fields from viem's `getTypesForEIP712Domain`, the signer's own rule, and throws (unrenderable) on a value its type cannot encode as shown, such as an object in a `string` field. `HIDDEN_CHARACTER` is now exported.
- tx-describe refuses calldata whose static arguments are not canonically ABI-encoded (`decode-failed`), so a bool, address, int or bytesN word cannot display a different value than a strict contract acts on. The check gives up and refuses once offsets revisit the same data more than a canonical encoding can, counting offsets that point past the calldata, so crafted calldata cannot hang the consent screen.
- tx-describe suppresses the native Value row only when a rendered amount field shows the same value. A mapping that lists `@.value` without rendering it as an amount no longer hides the ETH being sent.
