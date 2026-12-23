## MODIFIED Requirements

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
