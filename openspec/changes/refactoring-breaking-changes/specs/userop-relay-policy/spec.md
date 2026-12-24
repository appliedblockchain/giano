# Spec Delta

## MODIFIED Requirements

### Requirement: Allowlists are explicit choices
A target or paymaster allowlist SHALL accept `"any"` or a list of addresses, in a tenant's `perChain` entry and in a chain descriptor. Every tenant write path SHALL refuse an empty list in a tenant policy. An empty list already stored on a tenant, or in a chain descriptor, SHALL read as `"any"`.

#### Scenario: Empty list through the admin API
- **WHEN** a platform admin creates or patches a tenant with `perChain["8453"].allowedTargets: []`
- **THEN** the write is refused with a 400 that says to send `"any"` or addresses

#### Scenario: Recorded "any"
- **WHEN** a tenant's `perChain["8453"].allowedTargets` is `"any"`
- **THEN** any target is allowed on chain 8453

## ADDED Requirements

### Requirement: User-operation hex is validated before the policy runs
wallet-api SHALL refuse, before any policy check and before anything is forwarded, a user operation whose data field is not whole bytes or whose quantity field has more than 64 hex digits. The refusal SHALL be the relay's invalid-params error (`-32602`), or `400 validation` on a REST route that takes an operation.

#### Scenario: Odd-length call data
- **WHEN** a wallet sends `eth_sendUserOperation` with `callData` `0xabc`
- **THEN** the relay answers `-32602` naming `callData`, and nothing reaches the bundler

#### Scenario: Oversized quantity
- **WHEN** an operation's `maxFeePerGas` has 65 hex digits
- **THEN** the relay answers `-32602` naming `maxFeePerGas`

#### Scenario: Operation built by the wallet SDK
- **WHEN** wallet-core serialises an operation
- **THEN** wallet-api accepts its encoding
