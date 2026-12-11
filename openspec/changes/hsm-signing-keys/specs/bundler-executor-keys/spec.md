# Spec Delta

## Purpose

Defines how giano-bundler holds the executor keys that sign and pay gas for `handleOps` transactions: keys in its
environment for development and tests, or AWS KMS keys for live environments, with one key per submission lane and
no crash when the key service fails.

## ADDED Requirements

### Requirement: Executor keys come from the environment or from KMS
`BUNDLER_EXECUTOR_KIND` SHALL select where the executor keys live: `local` (the default) reads private keys from
`BUNDLER_EXECUTOR_PRIVATE_KEYS`, and `hsm` uses the AWS KMS `ECC_SECG_P256K1` keys whose key ARNs are listed,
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
- **WHEN** `BUNDLER_EXECUTOR_KEY_REFS` holds a value that is not a KMS key ARN (an alias ARN included), or lists one
  ARN twice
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
When a KMS call for a lane fails or misses its deadline, the bundler SHALL mark that lane unavailable, give it no new
operation, and keep running. It SHALL retry the lane in the background and return it to service when its key signs
again. A first broadcast that failed this way SHALL be tried on another lane. With no lane available, a new
operation SHALL fail at once. `/health` and `giano_executors` SHALL show each lane's availability, and `/health`
SHALL answer 503 while no lane is available.

#### Scenario: One key unreachable
- **WHEN** one of three KMS keys cannot be reached
- **THEN** the bundler serves with the other two lanes, and `/health` and `giano_executors` list that lane as
  unavailable

#### Scenario: Signing fails during a submission
- **WHEN** KMS refuses to sign a lane's transaction, or does not answer within the deadline
- **THEN** the lane is marked unavailable and the operation is submitted on another available lane

#### Scenario: Every key unreachable
- **WHEN** no executor key can be reached
- **THEN** the bundler keeps running, `/health` answers 503, a new operation fails at once with the internal error
  instead of waiting for a lane, and the lanes return to service when their keys answer

#### Scenario: A lane returns while operations wait
- **WHEN** operations wait for a busy lane and an unavailable lane returns to service
- **THEN** the returned lane takes the first waiting operation on each chain where no one holds it

#### Scenario: A lane returns while it still holds a transaction
- **WHEN** a lane returns to service while, on one chain, it still watches a pending transaction
- **THEN** on that chain the lane stays with its pending transaction, and it goes to a waiting operation or the idle
  pool only after that transaction is settled, so no two operations use the lane's nonces at the same time

#### Scenario: Key readable but signing refused
- **WHEN** KMS answers `GetPublicKey` for an unavailable lane's key but refuses `Sign`
- **THEN** the lane stays unavailable, because the background check returns a lane only when a signing probe succeeds

#### Scenario: Re-pricing cannot be signed
- **WHEN** a lane must re-price a pending transaction and KMS refuses to sign the replacement
- **THEN** the bundler keeps watching the pending transaction and tries the replacement again at the next interval,
  and the failed attempt does not count against the re-pricing or cancellation budget

#### Scenario: KMS outage longer than the re-pricing budget
- **WHEN** KMS cannot sign for longer than `maxReplacements` plus the cancellation attempts take, while a lane holds
  an under-priced transaction
- **THEN** the operation is not marked cancelled, no budget is used, and the lane re-prices the transaction once KMS
  answers again

### Requirement: Only a key-service error changes a lane's availability
Only an error from a KMS call (an AWS SDK error, a network error or a missed deadline) on a KMS lane SHALL mark that
lane unavailable or cause a retry on another lane. Any other signing error SHALL fail the operation with the internal
error and leave the lane available. A `local` lane SHALL never be marked unavailable.

#### Scenario: Signing error that is not a key-service error
- **WHEN** `signTransaction` fails for a reason other than a KMS call, on a `local` or a KMS lane
- **THEN** the operation fails with the internal error, the lane stays available, and the operation is not tried on
  another lane

### Requirement: A lane joins only with a known and unique address
A KMS lane whose address is not yet known SHALL take no part in submission, simulation, balance reads or metrics.
When its address becomes known, the lane SHALL join only if no other lane has the same address.

#### Scenario: Address known only after boot
- **WHEN** a KMS key does not answer at boot and answers later
- **THEN** the lane takes no operation, simulation or balance read until its address is known, and then joins the
  lanes of every chain

#### Scenario: Pending lane in the executor status
- **WHEN** `giano_executors` answers while one lane is pending and the others have addresses
- **THEN** each lane with an address keeps today's fields (address, balance, nonces) plus `available`, the pending
  lane is listed only in a separate `pendingLanes` field, and wallet-api's `GET /v1/platform/chains` still shows the
  gas price and the lanes with addresses

#### Scenario: Late address duplicates another lane
- **WHEN** the address that a KMS lane gets after boot equals another lane's address
- **THEN** the lane stays out of service, and the bundler logs both key references at error level
