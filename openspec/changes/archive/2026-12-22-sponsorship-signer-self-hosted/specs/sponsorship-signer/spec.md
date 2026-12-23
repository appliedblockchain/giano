# Spec Delta

## ADDED Requirements

### Requirement: The key reference's format gives the signer kind
wallet-api SHALL read the kind of its environment's signer from the format of `SPONSORSHIP_SIGNER_KEY_REF`: a KMS key ARN
is `hsm`, and a `0x`-prefixed 32-byte hex key is `local`. An empty value SHALL count as unset. With sponsorship enabled,
any other value SHALL refuse the start with a message that names the variable and both formats, and never shows the value.

#### Scenario: KMS key ARN
- **WHEN** wallet-api starts with sponsorship enabled and `SPONSORSHIP_SIGNER_KEY_REF` set to a KMS key ARN
- **THEN** its environment's signer is that KMS key

#### Scenario: Hex private key
- **WHEN** a `testnet` wallet-api starts with sponsorship enabled and `SPONSORSHIP_SIGNER_KEY_REF` set to a 32-byte hex key
- **THEN** its environment's signer is that local key

#### Scenario: Mistyped private key
- **WHEN** wallet-api starts with sponsorship enabled and a hex key that is one character too short
- **THEN** it refuses to start, and the message names `SPONSORSHIP_SIGNER_KEY_REF` and both formats, and does not contain
  the value

### Requirement: SPONSORSHIP_SIGNER_KIND has no effect
`SPONSORSHIP_SIGNER_KIND` SHALL NOT change which key signs or whether wallet-api starts. While wallet-api still recognises
the variable, it SHALL log one warning at boot when the variable has a value, saying that it is ignored and can be removed.
When the variable says `hsm` or `local` and the key's format gives the other kind, that warning SHALL also name both kinds
and say which key is the environment's signer. The warning SHALL NOT show the key or an unknown value of the variable.

#### Scenario: Variable still set after the upgrade
- **WHEN** wallet-api starts with `SPONSORSHIP_SIGNER_KIND=hsm` and a KMS key ARN in `SPONSORSHIP_SIGNER_KEY_REF`
- **THEN** it signs with that KMS key, and logs one warning that `SPONSORSHIP_SIGNER_KIND` is ignored

#### Scenario: Variable and key format differ
- **WHEN** a `testnet` wallet-api starts with `SPONSORSHIP_SIGNER_KIND=hsm` and a 32-byte hex key
- **THEN** its environment's signer is the local key, and it logs one warning that `SPONSORSHIP_SIGNER_KIND` is ignored, that
  it says `hsm`, and that the key is a local key, without the key's value

### Requirement: In a TEE install the environment chooses the signer
With `GIANO_KEY_CUSTODY=tee`, each wallet-api replica SHALL sign with the key from its own environment, and SHALL NOT use
or write the stored signer. With sponsorship enabled and no key, it SHALL refuse to start.

#### Scenario: Stored signer in a TEE install
- **WHEN** wallet-api runs with `GIANO_KEY_CUSTODY=tee`, a local key, and a signer stored in its database
- **THEN** it signs with the local key, and does not change the stored signer

#### Scenario: Another signer stored in a TEE install
- **WHEN** wallet-api starts with `GIANO_KEY_CUSTODY=tee`, and the stored signer is not the environment's
- **THEN** it logs a warning that the stored signer is not used and that names both signers, a local key by its address only

#### Scenario: Key rotated in a TEE install
- **WHEN** the operator of a TEE install changes the key in the environment and restarts wallet-api
- **THEN** wallet-api signs with the new key, and stores nothing

#### Scenario: KMS key ARN in a TEE install
- **WHEN** wallet-api starts with sponsorship enabled, `GIANO_KEY_CUSTODY=tee`, a KMS key ARN in
  `SPONSORSHIP_SIGNER_KEY_REF`, and `SPONSORSHIP_SIGNER_KIND` set to `local` or unset
- **THEN** it starts and signs with that KMS key, and does not use or write the stored signer

#### Scenario: No key in a TEE install
- **WHEN** wallet-api starts with sponsorship enabled, `GIANO_KEY_CUSTODY=tee` and no `SPONSORSHIP_SIGNER_KEY_REF`
- **THEN** it refuses to start, naming `SPONSORSHIP_SIGNER_KEY_REF`

## MODIFIED Requirements

### Requirement: The stock image signs with a KMS key
When the active signer is a KMS key, the published wallet-api image SHALL sign sponsorship authorisations with the AWS
KMS `ECC_SECG_P256K1` key whose key ARN is stored for it. It SHALL need no custom build and no code outside the image.
The signature SHALL be a 65-byte `(r, s, v)` value with a low `s`, which the paymaster's `ecrecover` accepts. A KMS
key SHALL be named by its key ARN, never by an alias ARN.

#### Scenario: KMS signer from configuration
- **WHEN** wallet-api starts with `SPONSORSHIP_ENABLED=true`, `SPONSORSHIP_SIGNER_KEY_REF` set to the ARN of a KMS
  secp256k1 key, and no stored signer
- **THEN** it starts, signs with that key, and logs the signer kind, the key reference and the key's address

#### Scenario: Signature recovers to the key's address
- **WHEN** wallet-api signs a sponsorship authorisation with the KMS signer
- **THEN** the signature's `s` is in the lower half of the curve order, and the EIP-712 digest recovers to the
  address derived from the key's public key

#### Scenario: Key reference is not a KMS key ARN
- **WHEN** wallet-api starts with sponsorship enabled and a `SPONSORSHIP_SIGNER_KEY_REF` that is neither a KMS key ARN nor
  a 32-byte hex key, for example an alias ARN
- **THEN** it refuses to start, and the message names `SPONSORSHIP_SIGNER_KEY_REF` and the expected formats

### Requirement: The stored signer comes first, then the environment's
wallet-api SHALL NOT write the signer at boot. Outside a TEE install, in every environment, it SHALL sign with the stored
signer when one exists, otherwise with the signer that `SPONSORSHIP_SIGNER_KEY_REF` names, and otherwise SHALL refuse
sponsorship. Once a signer is stored, this variable SHALL NOT change which key signs there. A stored local signer still needs
its key in this variable ("A stored local signer needs a local key").

#### Scenario: Existing deployment upgraded
- **WHEN** a deployment with a local key in its environment and no stored signer starts the new release
- **THEN** wallet-api signs with the local key as before, and writes no signer and no history entry

#### Scenario: Self-hosted install upgraded
- **WHEN** an install with `GIANO_ENVIRONMENT=reference`, a key in its environment and no stored signer starts the new
  release
- **THEN** wallet-api signs with the environment's key as before, and writes no signer and no history entry

#### Scenario: Self-hosted install after a switch
- **WHEN** a platform admin of an install with `GIANO_ENVIRONMENT=reference` and its own admin app has switched the signer
- **THEN** every replica signs with the stored signer from its next request, also after a restart

#### Scenario: Self-hosted rotation by environment
- **WHEN** a self-hosted install has no stored signer, and its operator sets `SPONSORSHIP_SIGNER_KEY_REF` to a new key and
  rolls wallet-api
- **THEN** each new replica signs with the new key, an old replica signs with its own key until it stops, and nothing
  is stored

#### Scenario: Replicas start together
- **WHEN** two replicas start at the same time with no stored signer
- **THEN** both sign with the environment's signer, and no signer and no history entry are stored

#### Scenario: HSM deployment with no key yet
- **WHEN** a `production` wallet-api outside a TEE install starts with sponsorship enabled, no `SPONSORSHIP_SIGNER_KEY_REF`
  and no stored signer
- **THEN** it starts, `/readyz` reports the sponsorship signer unavailable, and every sponsorship request is refused
  with `temporarily-unavailable` until a platform admin sets a KMS key

#### Scenario: Self-hosted install with no key yet
- **WHEN** wallet-api starts with `GIANO_ENVIRONMENT=reference`, no `GIANO_KEY_CUSTODY`, sponsorship enabled, no
  `SPONSORSHIP_SIGNER_KEY_REF` and no stored signer
- **THEN** it starts and logs a warning, `/readyz` reports the sponsorship signer unavailable, and every sponsorship request
  is refused with `temporarily-unavailable` until a platform admin sets a key, or the operator sets one in the environment
  and restarts wallet-api

#### Scenario: Key service down with no stored signer
- **WHEN** wallet-api runs with a KMS key ARN in `SPONSORSHIP_SIGNER_KEY_REF`, no stored signer, and KMS does not answer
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
- **WHEN** a KMS signer is stored and wallet-api starts with `SPONSORSHIP_SIGNER_KEY_REF` naming another key
- **THEN** it keeps signing with the stored signer, and logs a warning that names both keys, a local key by its address
  only

### Requirement: A stored local signer needs a local key
wallet-api SHALL sign with a stored local signer only when it has a local key with the stored address. Whether it
has a local key SHALL follow from its configuration, not from the deployment class. A production-class deployment has
one only in a self-hosted TEE install (`GIANO_KEY_CUSTODY=tee`), which does not use the stored signer.

#### Scenario: Production TEE install with a local key
- **WHEN** a self-hosted install with `GIANO_DEPLOYMENT_CLASS=production`, `GIANO_KEY_CUSTODY=tee` and a local key starts
- **THEN** wallet-api signs with the local key, and stores nothing

#### Scenario: Stored local signer without a local key
- **WHEN** wallet-api runs outside a TEE install, the stored signer is local, and wallet-api has no local key, or a local
  key with another address
- **THEN** wallet-api refuses sponsorship with `temporarily-unavailable`, reports the signer unavailable on
  `/readyz`, and logs the stored and the local address at error level

### Requirement: One sponsorship is signed by the key it names
For each sponsorship request, wallet-api SHALL use one signer for both the signer address in `paymasterData` and the
signature. When that signer is the stored one, it SHALL refuse the request with `temporarily-unavailable` when the key's
address differs from the stored address.

#### Scenario: Switch during a request
- **WHEN** a platform admin switches the signer while a sponsorship request is being signed
- **THEN** the request's authorisation names the address of the key that signed it

#### Scenario: Stored address does not match the key
- **WHEN** the stored address differs from the address of the stored KMS key
- **THEN** the request is refused with `temporarily-unavailable`, and wallet-api logs both addresses at error level

## REMOVED Requirements

### Requirement: In an environment with no admin app the environment chooses the signer
**Reason**: A self-hosted install can run its own admin app, so the environment's name no longer shows whether someone can
switch the signer. "The stored signer comes first, then the environment's" now applies to every install outside a TEE, and
"In a TEE install the environment chooses the signer" keeps the old rule for the TEE.
**Migration**: None. An install that never switched its signer has none stored, so its environment's signer keeps signing,
and a rotation through the environment works as before.
