# Spec Delta

## ADDED Requirements

### Requirement: A self-hosted install deploys from its own key
`deploy:cli core --self-hosted` (`SELF_HOSTED=true` in the deployer image) SHALL treat the signing key as the canonical deployer of the chain's network class for that run. Its own CREATE3 addresses SHALL be the expected ones, so a mainnet needs neither the wizard nor a configured mainnet canonical deployer. The key SHALL count as a deployer key for the role admin check.

#### Scenario: Unattended mainnet deploy from the install's key
- **WHEN** `core --self-hosted` signs for a mainnet chain with a key that is not a Giano canonical deployer, and the chain has no Giano contract yet
- **THEN** the plan has no blocker and no deviation, and the run deploys at the key's own addresses without a prompt

#### Scenario: Without the flag
- **WHEN** the same run omits `--self-hosted`
- **THEN** `core` refuses, as before

#### Scenario: Timelock and hand-off
- **WHEN** `timelock` and `handoff` run with the record a self-hosted `core` wrote
- **THEN** they take the paymaster from the record and need no flag

### Requirement: Self-hosted mode keeps every other gate
In self-hosted mode, an override, or a contract recorded away from the key's addresses, SHALL remain a deviation, and a mainnet SHALL still refuse it without confirmation. The flag SHALL be refused for any command but `core`, on a local chain, without a signing key, for a Giano canonical deployer, and during a rehearsal.

#### Scenario: Override on a self-hosted mainnet
- **WHEN** `core --self-hosted` signs for a mainnet chain whose profile overrides a contract address
- **THEN** the override is a deviation and the run refuses it

#### Scenario: Canonical deployer key
- **WHEN** `core --self-hosted` signs with a Giano canonical deployer's key
- **THEN** the run refuses before planning
