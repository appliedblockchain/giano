# Spec Delta

## Purpose

Defines how giano-bundler holds the executor keys that sign and pay gas for `handleOps` transactions: keys in its
environment for development and tests, or AWS KMS keys for live environments, with one key per submission lane and
no crash when the key service fails.

## ADDED Requirements

### Requirement: Executor keys come from the environment or from KMS
`BUNDLER_EXECUTOR_KIND` SHALL select where the executor keys live: `local` (the default) reads private keys from
`BUNDLER_EXECUTOR_PRIVATE_KEYS`, and `hsm` uses the AWS KMS `ECC_SECG_P256K1` keys whose ARNs are listed,
comma-separated, in `BUNDLER_EXECUTOR_KEY_REFS`. Each listed key SHALL be one submission lane. A configuration that
mixes the two kinds SHALL refuse start-up.

#### Scenario: Local keys keep working
- **WHEN** the bundler starts with `BUNDLER_EXECUTOR_PRIVATE_KEYS` set and `BUNDLER_EXECUTOR_KIND` unset
- **THEN** it starts with one lane per private key, as before

#### Scenario: KMS keys
- **WHEN** the bundler starts with `BUNDLER_EXECUTOR_KIND=hsm` and three KMS key ARNs in `BUNDLER_EXECUTOR_KEY_REFS`
- **THEN** it runs three lanes, each signing with its own KMS key, and logs each lane's address

#### Scenario: Mixed configuration
- **WHEN** the bundler starts with `BUNDLER_EXECUTOR_KIND=hsm` and `BUNDLER_EXECUTOR_PRIVATE_KEYS` set
- **THEN** it refuses to start and names both variables

#### Scenario: Invalid or repeated key reference
- **WHEN** `BUNDLER_EXECUTOR_KEY_REFS` holds a value that is not a KMS key or alias ARN, or lists one ARN twice
- **THEN** the bundler refuses to start and says which rule failed

### Requirement: KMS executor keys never enter the process
With `BUNDLER_EXECUTOR_KIND=hsm`, the bundler SHALL receive only key references. It SHALL NOT read executor private
key material, and SHALL reach KMS with the credentials of its runtime role. Each transaction SHALL be signed by
sending only its 32-byte signing hash to KMS.

#### Scenario: Transaction signed through KMS
- **WHEN** a KMS lane sends a `handleOps` transaction
- **THEN** the chain accepts it as sent from that lane's address, and the bundler sent only the transaction's signing
  hash to KMS

### Requirement: A key-service failure takes a lane out of service, not the process
When a lane's key cannot be reached at boot or fails to sign, the bundler SHALL mark that lane unavailable, give it no
new operation, and keep running. It SHALL retry the lane in the background and return it to service when its key
answers. An operation whose signature failed SHALL be tried on another available lane. `/health` and
`giano_executors` SHALL show each lane's availability, and `/health` SHALL answer 503 while no lane is available.

#### Scenario: One key unreachable
- **WHEN** one of three KMS keys cannot be reached
- **THEN** the bundler serves with the other two lanes, and `/health` and `giano_executors` list that lane as
  unavailable

#### Scenario: Signing fails during a submission
- **WHEN** KMS refuses to sign a lane's transaction
- **THEN** the lane is marked unavailable and the operation is submitted on another available lane

#### Scenario: Every key unreachable
- **WHEN** no executor key can be reached
- **THEN** the bundler keeps running, `/health` answers 503, and the lanes return to service when their keys answer

#### Scenario: Re-pricing cannot be signed
- **WHEN** a lane must re-price a pending transaction and KMS refuses to sign the replacement
- **THEN** the bundler keeps watching the pending transaction and tries the replacement again at the next interval
