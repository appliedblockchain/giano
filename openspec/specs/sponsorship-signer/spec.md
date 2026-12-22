# sponsorship-signer Specification

## Purpose

Defines how wallet-api holds and uses the key that signs sponsorship authorisations for `GianoPaymaster`: where the
key may live, where the choice of key is stored and how a change takes effect, how wallet-api checks that the
paymaster accepts the key, and how it behaves when the key service is down.

## Requirements

### Requirement: The stock image signs with a KMS key
When the active signer is a KMS key, the published wallet-api image SHALL sign sponsorship authorisations with the AWS
KMS `ECC_SECG_P256K1` key whose key ARN is stored for it. It SHALL need no custom build and no code outside the image.
The signature SHALL be a 65-byte `(r, s, v)` value with a low `s`, which the paymaster's `ecrecover` accepts. A KMS
key SHALL be named by its key ARN, never by an alias ARN.

#### Scenario: KMS signer from configuration
- **WHEN** wallet-api starts with `SPONSORSHIP_ENABLED=true`, `SPONSORSHIP_SIGNER_KIND=hsm`,
  `SPONSORSHIP_SIGNER_KEY_REF` set to the ARN of a KMS secp256k1 key, and no stored signer
- **THEN** it starts, signs with that key, and logs the signer kind, the key reference and the key's address

#### Scenario: Signature recovers to the key's address
- **WHEN** wallet-api signs a sponsorship authorisation with the KMS signer
- **THEN** the signature's `s` is in the lower half of the curve order, and the EIP-712 digest recovers to the
  address derived from the key's public key

#### Scenario: Key reference is not a KMS key ARN
- **WHEN** wallet-api starts with `SPONSORSHIP_SIGNER_KIND=hsm` and a `SPONSORSHIP_SIGNER_KEY_REF` that is not a KMS
  key ARN, for example an alias ARN
- **THEN** it refuses to start, and the message names `SPONSORSHIP_SIGNER_KEY_REF` and the expected format

### Requirement: The HSM signing key never enters the process
With a KMS signer, wallet-api SHALL hold only the key reference. It SHALL NOT read private key material from its
environment, files, database or the key service. It SHALL reach the key service with the credentials of its runtime
role, and SHALL NOT require static access keys. The database SHALL never hold a private key of any kind.

#### Scenario: No credentials in the environment
- **WHEN** wallet-api runs as an ECS task with a KMS signer and no AWS access key variables
- **THEN** it signs with the task role's credentials

#### Scenario: Only digests leave the process
- **WHEN** wallet-api uses a KMS key, to sign a sponsorship authorisation, to read the key's address or to probe the
  key
- **THEN** it sends the key service only 32-byte digests to sign (the authorisation's EIP-712 digest, or the fixed
  probe digest) and public-key reads, and it never sends or receives private key material

#### Scenario: Local signer stored
- **WHEN** the active signer is a local key
- **THEN** the database holds its kind and address only, and wallet-api signs with the private key from its
  environment

### Requirement: The active signer is stored in the database
wallet-api SHALL store the active sponsorship signer (its kind, its KMS key ARN when it has one, and its address) in
the database when a platform admin switches it, with a version and an append-only history of every change. A stored
change SHALL apply on every replica from its next sponsorship request, with no restart.

#### Scenario: Switch reaches every replica
- **WHEN** a platform admin switches the signer while two replicas run
- **THEN** each replica signs its next sponsorship request with the new key, with no restart

### Requirement: The stored signer comes first, then the environment's
wallet-api SHALL NOT write the signer at boot. In an environment with an admin app, it SHALL sign with the stored
signer when one exists, otherwise with the signer that `SPONSORSHIP_SIGNER_KIND` and `SPONSORSHIP_SIGNER_KEY_REF`
name, and otherwise SHALL refuse sponsorship. Once a signer is stored, these variables SHALL NOT change which key
signs there.

#### Scenario: Existing deployment upgraded
- **WHEN** a deployment with `SPONSORSHIP_SIGNER_KIND=local` and no stored signer starts the new release
- **THEN** wallet-api signs with the local key as before, and writes no signer and no history entry

#### Scenario: Replicas start together
- **WHEN** two replicas start at the same time with no stored signer
- **THEN** both sign with the environment's signer, and no signer and no history entry are stored

#### Scenario: HSM deployment with no key yet
- **WHEN** wallet-api starts with `SPONSORSHIP_SIGNER_KIND=hsm`, no `SPONSORSHIP_SIGNER_KEY_REF` and no stored signer
- **THEN** it starts, `/readyz` reports the sponsorship signer unavailable, and every sponsorship request is refused
  with `temporarily-unavailable` until a platform admin sets a key

#### Scenario: Key service down with no stored signer
- **WHEN** wallet-api runs with `SPONSORSHIP_SIGNER_KIND=hsm`, a key ARN, no stored signer, and KMS does not answer
- **THEN** sponsorship is refused with `temporarily-unavailable` while KMS does not answer, and resumes once it answers,
  with no restart

#### Scenario: First switch
- **WHEN** a platform admin switches the signer while none is stored
- **THEN** the signer is stored with version 1, and its history entry records the environment's signer as the
  signer before

#### Scenario: First switch while KMS does not give the environment key's address
- **WHEN** a platform admin switches the signer while none is stored, the environment names a KMS key, and KMS does not
  give that key's address
- **THEN** the switch is refused, and no signer and no history entry are stored, so the history never loses the key
  that signed until then

#### Scenario: Environment changed after a switch
- **WHEN** a signer is stored and wallet-api starts with `SPONSORSHIP_SIGNER_KEY_REF` naming another key
- **THEN** it keeps signing with the stored signer, and logs a warning that names both keys

### Requirement: In an environment with no admin app the environment chooses the signer
In the environments that run no paymaster-admin (`reference`, `local-dev` and `local-sepolia`), each wallet-api replica
SHALL sign with the key from its own environment, and SHALL NOT read or write the stored signer. The rule SHALL come
from each environment's entry in `environments.ts`, with no new variable.

#### Scenario: Self-hosted rotation by environment
- **WHEN** a Self-Hosted Deployment's operator sets `SPONSORSHIP_SIGNER_KEY_REF` to a new key and rolls wallet-api
- **THEN** each new replica signs with the new key, an old replica signs with its own key until it stops, and nothing
  is stored

#### Scenario: Local key changed in a local stack
- **WHEN** a developer changes the local signer key of a `local-dev` stack and restarts wallet-api
- **THEN** wallet-api signs with the new local key, and writes nothing

#### Scenario: Environment with an admin app keeps the stored signer
- **WHEN** an environment with an admin app, such as `dev` or `e2e`, starts with `SPONSORSHIP_SIGNER_KEY_REF` naming
  another key than the stored one
- **THEN** it signs with the stored signer, as in "Environment changed after a switch"

### Requirement: A stored local signer needs a local key
wallet-api SHALL sign with a stored local signer only when it has a local key with the stored address. Whether it
has a local key SHALL follow from its configuration, not from the deployment class. A production-class deployment has
one only in a self-hosted TEE install (`GIANO_KEY_CUSTODY=tee`). In an environment with no admin app, wallet-api signs
with the signer from its environment instead.

#### Scenario: Production TEE install with a local key
- **WHEN** a self-hosted install with `GIANO_DEPLOYMENT_CLASS=production`, `GIANO_KEY_CUSTODY=tee` and
  `SPONSORSHIP_SIGNER_KIND=local` starts
- **THEN** wallet-api signs with the local key, and stores nothing

#### Scenario: Stored local signer without a local key
- **WHEN** the stored signer is local and wallet-api has no local key, or a local key with another address
- **THEN** wallet-api refuses sponsorship with `temporarily-unavailable`, reports the signer unavailable on
  `/readyz`, and logs the stored and the local address at error level

### Requirement: One sponsorship is signed by the key it names
For each sponsorship request, wallet-api SHALL use one signer for both the signer address in `paymasterData` and the
signature: the stored signer, or in an environment with no admin app the signer from its environment. Elsewhere, it
SHALL refuse the request with `temporarily-unavailable` when the key's address differs from the stored
address.

#### Scenario: Switch during a request
- **WHEN** a platform admin switches the signer while a sponsorship request is being signed
- **THEN** the request's authorisation names the address of the key that signed it

#### Scenario: Stored address does not match the key
- **WHEN** the stored address differs from the address of the stored KMS key
- **THEN** the request is refused with `temporarily-unavailable`, and wallet-api logs both addresses at error level

### Requirement: The signer is in the paymaster's signer set before a chain is sponsored
wallet-api SHALL check that the active signer's address is in the paymaster's signer set on each chain it sponsors,
and SHALL never stop because of the check. With a KMS signer, it SHALL refuse sponsorship with
`temporarily-unavailable` on a chain until the address is confirmed there, and SHALL log a missing address at error
level with the chain, the paymaster and the address. With a local signer, the check SHALL only log a warning.

#### Scenario: Unregistered HSM key
- **WHEN** wallet-api starts with a KMS signer whose address is not a signer on one reachable sponsoring chain's
  paymaster
- **THEN** it starts, refuses sponsorship on that chain with `temporarily-unavailable`, logs that chain, its paymaster
  and the address at error level, and serves the other chains

#### Scenario: Registered HSM key
- **WHEN** wallet-api starts with a KMS signer whose address is a signer on every reachable sponsoring chain's
  paymaster
- **THEN** it starts and serves sponsorship on those chains

#### Scenario: HSM key registered after boot
- **WHEN** the KMS signer's address is added to a chain's signer set while wallet-api runs
- **THEN** wallet-api starts to sponsor on that chain after the next background check, with no restart

#### Scenario: HSM key removed while running
- **WHEN** the KMS signer's address is removed from a chain's signer set while wallet-api runs
- **THEN** wallet-api refuses sponsorship on that chain with `temporarily-unavailable` after the next background
  check, logs it once at error level, and keeps serving the other chains

#### Scenario: Chain unreachable at boot
- **WHEN** wallet-api runs with a KMS signer, and a sponsoring chain is unreachable at boot and becomes reachable
  later
- **THEN** wallet-api checks the signer set on that chain before it sponsors there, and refuses sponsorship on that
  chain with `temporarily-unavailable` while the address is missing

#### Scenario: First request after a switch on another replica
- **WHEN** a replica that did not write the switch receives a sponsorship request on a chain where the new KMS
  address is registered
- **THEN** it checks the address on that chain and signs the request, without waiting for the background check

#### Scenario: Switch back on another replica
- **WHEN** replica R2 holds results for address A, a platform admin switches from A to B and back to A on replica R1,
  and R2 then receives a sponsorship request on a chain
- **THEN** R2 does not use a result from before the switches: it uses a result for the new version, or checks the
  address on that chain itself before it signs

#### Scenario: Local key not yet registered
- **WHEN** wallet-api runs with a local signer whose address is not yet a signer
- **THEN** it logs a warning that names the chain and the address, and does not refuse sponsorship because of the
  check

### Requirement: A key-service outage degrades sponsorship without a crash
When the key service cannot be reached, refuses a request, or does not answer within the call's deadline, wallet-api
SHALL keep running. Every key-service call SHALL have a deadline. `/readyz` SHALL report the sponsorship signer
unavailable, and a sponsorship request SHALL be refused with `temporarily-unavailable`, not with a rule refusal. The
readiness check SHALL make the key service sign, not only read a cached value. When the key service recovers, both SHALL
recover without a restart.

#### Scenario: Key service down
- **WHEN** the KMS key cannot be reached
- **THEN** `/readyz` answers 503 with "the sponsorship signer is unavailable", and a sponsorship request is refused
  with `temporarily-unavailable`

#### Scenario: Key service does not answer
- **WHEN** a KMS call does not answer, for example because traffic to KMS is dropped
- **THEN** the call fails at its deadline, the sponsorship request is refused with `temporarily-unavailable` instead
  of waiting, and `/readyz` answers 503 instead of waiting

#### Scenario: Key readable but signing refused
- **WHEN** KMS answers `GetPublicKey` for the key but refuses `Sign`
- **THEN** `/readyz` answers 503 with "the sponsorship signer is unavailable", and a sponsorship request is refused
  with `temporarily-unavailable`

#### Scenario: Key service recovers
- **WHEN** the KMS key becomes reachable again
- **THEN** `/readyz` reports ready and sponsorship requests are signed, with no restart

#### Scenario: Key service down at boot
- **WHEN** wallet-api starts with a stored KMS signer and the KMS key cannot be reached
- **THEN** wallet-api starts with sponsorship unavailable, runs the signer-set check once the key can be reached, and
  does not sponsor on a chain where the address is missing

### Requirement: The readiness probe leaves out the signer
`/readyz` SHALL accept an optional query parameter `signer=skip`. With it, `/readyz` SHALL run the database check and
the "at least one ready chain" check and SHALL leave out the sponsorship signer check. The Helm readinessProbe SHALL
use `/readyz?signer=skip`, so a key-service outage does not take every instance out of service, and an instance that
lost its database or every chain does.

#### Scenario: Readiness without the signer during an outage
- **WHEN** the KMS key cannot be reached, and the database and at least one chain are ready
- **THEN** `/readyz?signer=skip` answers 200, and `/readyz` answers 503 with "the sponsorship signer is unavailable"

#### Scenario: Readiness without the signer when the database fails
- **WHEN** the database cannot be reached
- **THEN** `/readyz?signer=skip` answers 503 with "database unavailable"
