# Spec Delta

## MODIFIED Requirements

### Requirement: Operator tools sign their RPC requests on request
`deploy:cli` and `provision:paymaster` SHALL accept `--signed-rpc`. With it, every RPC request after the chain id read SHALL carry `x-timestamp` (RFC 3339) and `x-signature`. The chain id read goes unsigned, because the signature covers the chain id. The signature is the operator key's EIP-191 signature of the chain id, the exact HTTP body and the timestamp, joined. `--signed-rpc` without an operator key SHALL be refused before any request is sent.

#### Scenario: Role-gated call through a gateway that rewrites `from`
- **WHEN** `provision:paymaster --signed-rpc` estimates a call that needs a role the operator holds, through an RPC that replaces `from` on unsigned calls
- **THEN** the estimate runs as the operator, and provisioning succeeds

#### Scenario: Flag without a key
- **WHEN** `deploy:cli core --signed-rpc` runs without `CANONICAL_DEPLOYER_PRIVATE_KEY`
- **THEN** the command exits non-zero, says the flag needs a key, and sends no request

#### Scenario: Flag absent
- **WHEN** either command runs without `--signed-rpc`
- **THEN** no request carries `x-timestamp` or `x-signature`
