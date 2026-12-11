# Spec Delta

## Purpose

Defines how wallet-api holds and uses the key that signs sponsorship authorisations for `GianoPaymaster`: where the
key may live, how wallet-api proves at boot that the paymaster accepts it, and how it behaves when the key service is
down.

## ADDED Requirements

### Requirement: The stock image signs with a KMS key by configuration
With `SPONSORSHIP_SIGNER_KIND=hsm`, the published wallet-api image SHALL sign sponsorship authorisations with the AWS
KMS `ECC_SECG_P256K1` key whose key ARN is `SPONSORSHIP_SIGNER_KEY_REF`. It SHALL need no custom build and no code
outside the image. The signature SHALL be a 65-byte `(r, s, v)` value with a low `s`, which the paymaster's
`ecrecover` accepts.

#### Scenario: KMS signer boots from configuration
- **WHEN** wallet-api starts with `SPONSORSHIP_ENABLED=true`, `SPONSORSHIP_SIGNER_KIND=hsm` and
  `SPONSORSHIP_SIGNER_KEY_REF` set to the ARN of a registered KMS secp256k1 key
- **THEN** it starts, and logs the signer kind, the key reference and the key's address

#### Scenario: Signature recovers to the key's address
- **WHEN** wallet-api signs a sponsorship authorisation with the KMS signer
- **THEN** the signature's `s` is in the lower half of the curve order, and the EIP-712 digest recovers to the
  address derived from the key's public key

#### Scenario: Key reference is not a KMS key ARN
- **WHEN** wallet-api starts with `SPONSORSHIP_SIGNER_KIND=hsm` and a `SPONSORSHIP_SIGNER_KEY_REF` that is not a KMS
  key ARN, for example an alias ARN
- **THEN** it refuses to start, and the message names `SPONSORSHIP_SIGNER_KEY_REF` and the expected format

### Requirement: The HSM signing key never enters the process
With `SPONSORSHIP_SIGNER_KIND=hsm`, wallet-api SHALL receive only the key reference. It SHALL NOT read private key
material from its environment, files or the key service. It SHALL reach the key service with the credentials of its
runtime role, and SHALL NOT require static access keys.

#### Scenario: No credentials in the environment
- **WHEN** wallet-api runs as an ECS task with `SPONSORSHIP_SIGNER_KIND=hsm` and no AWS access key variables
- **THEN** it signs with the task role's credentials

#### Scenario: Only digests leave the process
- **WHEN** wallet-api signs a sponsorship authorisation with the KMS signer
- **THEN** the only request it sends to the key service is a signature over the 32-byte EIP-712 digest

### Requirement: The signer is in the paymaster's signer set before a chain is sponsored
wallet-api SHALL check that the signer's address is in the paymaster's signer set on each chain it sponsors, at boot
and again in the background. The check SHALL never stop wallet-api. With `hsm`, wallet-api SHALL refuse sponsorship
with `temporarily-unavailable` on a chain until the address is confirmed there, and SHALL log a missing address at
error level with the chain, the paymaster and the address. With `local`, the check SHALL only log a warning and SHALL
NOT block sponsorship.

#### Scenario: Unregistered HSM key
- **WHEN** wallet-api starts with `SPONSORSHIP_SIGNER_KIND=hsm` and the key's address is not a signer on one
  reachable sponsoring chain's paymaster
- **THEN** it starts, refuses sponsorship on that chain with `temporarily-unavailable`, logs that chain, its paymaster
  and the address at error level, and serves the other chains

#### Scenario: Registered HSM key
- **WHEN** wallet-api starts with `SPONSORSHIP_SIGNER_KIND=hsm` and the key's address is a signer on every reachable
  sponsoring chain's paymaster
- **THEN** it starts and serves sponsorship on those chains

#### Scenario: HSM key registered after boot
- **WHEN** the `hsm` key's address is added to a chain's signer set while wallet-api runs
- **THEN** wallet-api starts to sponsor on that chain after the next background check, with no restart

#### Scenario: HSM key removed while running
- **WHEN** the `hsm` key's address is removed from a chain's signer set while wallet-api runs
- **THEN** wallet-api refuses sponsorship on that chain with `temporarily-unavailable` after the next background
  check, logs it once at error level, and keeps serving the other chains

#### Scenario: Chain unreachable at boot
- **WHEN** wallet-api runs with `SPONSORSHIP_SIGNER_KIND=hsm`, and a sponsoring chain is unreachable at boot and
  becomes reachable later
- **THEN** wallet-api checks the signer set on that chain before it sponsors there, and refuses sponsorship on that
  chain with `temporarily-unavailable` while the address is missing

#### Scenario: Local key not yet registered
- **WHEN** wallet-api starts with `SPONSORSHIP_SIGNER_KIND=local` and the key's address is not yet a signer
- **THEN** it starts, logs a warning that names the chain and the address, and does not refuse sponsorship because
  of the check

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
- **WHEN** wallet-api starts with `SPONSORSHIP_SIGNER_KIND=hsm` and the KMS key cannot be reached
- **THEN** wallet-api starts with sponsorship unavailable, runs the signer-set check once the key can be reached, and
  does not sponsor on a chain where the address is missing
