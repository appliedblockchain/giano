## MODIFIED Requirements

### Requirement: The stock image signs with a KMS key
When the active signer is a KMS key, which is possible only outside a TEE install, the published wallet-api image SHALL
sign sponsorship authorisations with the AWS KMS `ECC_SECG_P256K1` key whose key ARN is stored for it. It SHALL need no
custom build and no code outside the image. The signature SHALL be a 65-byte `(r, s, v)` value with a low `s`, which the
paymaster's `ecrecover` accepts. A KMS key SHALL be named by its key ARN, never by an alias ARN.

#### Scenario: KMS signer from configuration
- **WHEN** wallet-api starts outside a TEE install with `SPONSORSHIP_ENABLED=true`, `SPONSORSHIP_SIGNER_KEY_REF` set to
  the ARN of a KMS secp256k1 key, and no stored signer
- **THEN** it starts, signs with that key, and logs the signer kind, the key reference and the key's address

#### Scenario: Signature recovers to the key's address
- **WHEN** wallet-api signs a sponsorship authorisation with the KMS signer
- **THEN** the signature's `s` is in the lower half of the curve order, and the EIP-712 digest recovers to the
  address derived from the key's public key

#### Scenario: Key reference is not a KMS key ARN
- **WHEN** wallet-api starts with sponsorship enabled and a `SPONSORSHIP_SIGNER_KEY_REF` that is neither a KMS key ARN nor
  a 32-byte hex key, for example an alias ARN
- **THEN** it refuses to start, and the message names `SPONSORSHIP_SIGNER_KEY_REF` and the expected formats

### Requirement: The key reference's format gives the signer kind
wallet-api SHALL read the kind of its environment's signer from the format of `SPONSORSHIP_SIGNER_KEY_REF`: a KMS key ARN
is `hsm`, and a `0x`-prefixed 32-byte hex key is `local`. An empty value SHALL count as unset. With sponsorship enabled,
any other value SHALL refuse the start with a message that names the variable and both formats, and never shows the value.

#### Scenario: KMS key ARN
- **WHEN** wallet-api starts outside a TEE install with sponsorship enabled and `SPONSORSHIP_SIGNER_KEY_REF` set to a KMS
  key ARN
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
- **WHEN** wallet-api starts outside a TEE install with `SPONSORSHIP_SIGNER_KIND=hsm` and a KMS key ARN in
  `SPONSORSHIP_SIGNER_KEY_REF`
- **THEN** it signs with that KMS key, and logs one warning that `SPONSORSHIP_SIGNER_KIND` is ignored

#### Scenario: Variable and key format differ
- **WHEN** a `testnet` wallet-api starts with `SPONSORSHIP_SIGNER_KIND=hsm` and a 32-byte hex key
- **THEN** its environment's signer is the local key, and it logs one warning that `SPONSORSHIP_SIGNER_KIND` is ignored, that
  it says `hsm`, and that the key is a local key, without the key's value

### Requirement: In a TEE install the environment chooses the signer
With `GIANO_KEY_CUSTODY=tee`, each wallet-api replica SHALL sign with the key from its own environment, and SHALL NOT use
or write the stored signer. With sponsorship enabled, it SHALL refuse to start with no key, and with a KMS key in every
deployment class, because a KMS key is outside the TEE. The refusal of a KMS key SHALL name `SPONSORSHIP_SIGNER_KEY_REF`,
give the TEE as the reason, and never show the value.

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
- **WHEN** wallet-api starts with sponsorship enabled, `GIANO_KEY_CUSTODY=tee` and a KMS key ARN in
  `SPONSORSHIP_SIGNER_KEY_REF`, in the `production` class or in any other class
- **THEN** it refuses to start, and the message names `SPONSORSHIP_SIGNER_KEY_REF`, gives the TEE as the reason, and does
  not contain the ARN

#### Scenario: No key in a TEE install
- **WHEN** wallet-api starts with sponsorship enabled, `GIANO_KEY_CUSTODY=tee` and no `SPONSORSHIP_SIGNER_KEY_REF`
- **THEN** it refuses to start, naming `SPONSORSHIP_SIGNER_KEY_REF`
