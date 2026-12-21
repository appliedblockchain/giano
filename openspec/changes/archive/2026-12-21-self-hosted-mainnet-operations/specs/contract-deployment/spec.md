# Spec Delta

## MODIFIED Requirements

### Requirement: A self-hosted install deploys from its own key
`deploy:cli core --self-hosted` (`SELF_HOSTED=true` in the deployer image) SHALL treat the signing key as the canonical deployer of the chain's network class for that run. Its own CREATE3 addresses SHALL be the expected ones, so a mainnet needs neither the wizard nor a configured mainnet canonical deployer. The key SHALL count as a deployer key for the role admin check. A run that completes SHALL mark the chain's deployment record as self-hosted, with the key as the record's deployer.

#### Scenario: Unattended mainnet deploy from the install's key
- **WHEN** `core --self-hosted` signs for a mainnet chain with a key that is not a Giano canonical deployer, and the chain has no Giano contract yet
- **THEN** the plan has no blocker and no deviation, and the run deploys at the key's own addresses without a prompt

#### Scenario: Without the flag
- **WHEN** the same run omits `--self-hosted`, and the chain's record is not marked self-hosted
- **THEN** `core` refuses, as before

#### Scenario: Timelock and hand-off
- **WHEN** `timelock` and `handoff` run with the record a self-hosted `core` wrote
- **THEN** they take the paymaster from the record and need no flag

#### Scenario: The record is marked
- **WHEN** `core --self-hosted` completes, whether it deployed contracts or found them all in place
- **THEN** the chain's record is marked self-hosted and names the key as its deployer

#### Scenario: A record written before the marker existed
- **WHEN** `core --self-hosted` reruns with the same key on a record that an earlier self-hosted run wrote without the marker
- **THEN** it deploys nothing and adds the marker

#### Scenario: A record another deployer wrote
- **WHEN** `core --self-hosted` signs with a key, and the chain's record names a different deployer
- **THEN** the run refuses before planning, and the record is unchanged

#### Scenario: A record with no deployer that lists another deployer's contracts
- **WHEN** `core --self-hosted` signs with a key, and the chain's record names no deployer but lists a contract or upgrade target that is neither at the key's CREATE3 address for its label nor at the profile's override for that contract
- **THEN** the run refuses before planning, and the record is unchanged

#### Scenario: A record with no deployer that lists the key's own contracts
- **WHEN** `core --self-hosted` signs with a key, and the chain's record names no deployer and lists only contracts at the key's CREATE3 addresses
- **THEN** the run marks the record self-hosted and names the key as its deployer

### Requirement: Self-hosted mode keeps every other gate
In self-hosted mode, an override, or a contract recorded away from the key's addresses, SHALL remain a deviation, and a mainnet SHALL still refuse it without confirmation. The flag SHALL be refused for any command but `core`, on a local chain, without a signing key, for a Giano canonical deployer, and during a rehearsal. A record marked self-hosted SHALL be refused when it names a Giano canonical deployer, and during a rehearsal.

#### Scenario: Override on a self-hosted mainnet
- **WHEN** `core --self-hosted` signs for a mainnet chain whose profile overrides a contract address
- **THEN** the override is a deviation and the run refuses it

#### Scenario: Canonical deployer key
- **WHEN** `core --self-hosted` signs with a Giano canonical deployer's key
- **THEN** the run refuses before planning

#### Scenario: A marked record that names a Giano canonical deployer
- **WHEN** any command reads a record marked self-hosted whose deployer is a Giano canonical deployer
- **THEN** it refuses before reading the chain's contracts, and sends nothing

#### Scenario: The flag on another command
- **WHEN** `--self-hosted` is passed to a command other than `core`
- **THEN** the command refuses, saying that it reads the self-hosted deployer from the deployment record

## ADDED Requirements

### Requirement: The deployment record marks a self-hosted chain
A deployment record SHALL state whether its chain is self-hosted, that is, whether its deployer is the install's own key and not a Giano canonical deployer. A record without that field SHALL load as not self-hosted.

#### Scenario: A record without the self-hosted field
- **WHEN** the tooling reads a record written before the self-hosted field existed
- **THEN** it loads the record and treats the chain as not self-hosted

#### Scenario: A marked record with no deployer
- **WHEN** any command reads a record marked self-hosted that names no deployer
- **THEN** it refuses before reading the chain's contracts, and sends nothing

### Requirement: Later operations on a self-hosted chain use the recorded deployer
When a chain's record is marked self-hosted, provisioning, sponsorship, `core`, `upgrade` and the doctor SHALL treat the recorded deployer as the chain's canonical deployer, with no flag, and SHALL NOT depend on the class's configured canonical deployer. Every mainnet provisioning rule SHALL still apply.

#### Scenario: Provisioning a self-hosted mainnet
- **WHEN** an operator runs `contracts:provision` or `contracts:sponsorship`, with or without `--plan`, for a mainnet chain whose record is marked self-hosted, while the mainnet canonical deployer is not configured
- **THEN** the run passes the canonical deployer check, verifies the core deployment at the recorded deployer's addresses, and continues to the usual checks and typed confirmation

#### Scenario: Mainnet provisioning rules on a self-hosted chain
- **WHEN** provisioning on a self-hosted mainnet asks to grant every role to one address
- **THEN** provisioning refuses before sending anything, as on any mainnet

#### Scenario: Upgrading a self-hosted mainnet
- **WHEN** `deploy:cli upgrade` signs with the recorded deployer's key for a mainnet chain whose record is marked self-hosted
- **THEN** it deploys the upgrade target at that key's CREATE3 address for the versioned label, with no deviation

#### Scenario: Upgrading a self-hosted mainnet with another key
- **WHEN** `deploy:cli upgrade` signs with any other key for that chain
- **THEN** it refuses before deploying anything

#### Scenario: Core with another key on a self-hosted chain
- **WHEN** `core` signs without `--self-hosted`, with a key that is not the recorded deployer, for a chain whose record is marked self-hosted
- **THEN** it refuses before planning, sends nothing, and the record is unchanged

#### Scenario: Verify-only core run on a self-hosted chain
- **WHEN** `core` runs without a signing key for a chain whose record is marked self-hosted
- **THEN** it verifies the contracts at the recorded deployer's addresses

#### Scenario: Doctor on a self-hosted mainnet
- **WHEN** the doctor checks, with the chain's profile, a mainnet chain whose record is marked self-hosted and whose contracts sit at the recorded deployer's addresses
- **THEN** it reports them as deterministic, and reports no undeclared deviation
