# Spec Delta

## ADDED Requirements

### Requirement: HSM-held keys have a rotation runbook without downtime
The repository SHALL hold a runbook to rotate the KMS sponsorship signer and the KMS bundler executor keys with no
downtime. Sponsorship signer: register the new address on every paymaster, switch wallet-api, then remove the old
address. Executor: fund the new address on every chain, switch the bundler, then drain the old address. For both
keys, the key inventory SHALL give the store that each workspace uses today, and the KMS key that a workspace uses
once its kind is `hsm`.

#### Scenario: Sponsorship signer rotated
- **WHEN** an operator follows the runbook to replace the sponsorship signer's KMS key
- **THEN** the new address is a signer on every sponsoring chain's paymaster before wallet-api switches to it, and
  the old address is removed only after no running wallet-api task uses it

#### Scenario: Executor key rotated
- **WHEN** an operator follows the runbook to replace a bundler executor's KMS key
- **THEN** the new address is funded on every chain before the bundler switches to it, and the old address is drained
  only after its pending transactions are mined

#### Scenario: Inventory lookup
- **WHEN** a reader looks up the bundler executor in `docs/key-ceremony.md`
- **THEN** it names, for each workspace, the store in use today (the Secrets Manager key while the workspace's
  `bundler_executor_kind` is `local`), and the KMS key (`BUNDLER_EXECUTOR_KIND=hsm`) that the workspace uses once it
  switches
