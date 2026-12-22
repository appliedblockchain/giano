# Spec Delta

## ADDED Requirements

### Requirement: Every service key of a TEE install stays inside the TEE
With `GIANO_KEY_CUSTODY=tee`, every private key that a Giano service signs with SHALL be held inside the TEE, the
sponsorship signer and the bundler executors included. A service SHALL NOT sign with a key held outside the TEE, such as a
KMS key. A service that gains support for such keys SHALL refuse them in a TEE install.

#### Scenario: KMS key for the sponsorship signer
- **WHEN** wallet-api starts in a TEE install with sponsorship enabled and a KMS key as its sponsorship signer
- **THEN** it refuses to start, and gives the TEE as the reason

#### Scenario: Operator reads the key rule
- **WHEN** an operator reads the `GIANO_KEY_CUSTODY` documentation in `specs/DEVELOPER-GUIDE.md`
- **THEN** it says that the sponsorship key and the bundler executor keys are created and kept inside the TEE, and that a
  KMS key is refused

## MODIFIED Requirements

### Requirement: Production-class signing never uses an in-process key
In a `production` deployment class with sponsorship enabled, wallet-api SHALL continue to refuse a local key in
`SPONSORSHIP_SIGNER_KEY_REF`, except inside a TEE (`GIANO_KEY_CUSTODY=tee`, next requirement). The ABIP-8
runbook SHALL state that the production sponsorship signer is created inside the HSM or KMS, or imported there by
DevOps from a ceremony, and is never exported.

#### Scenario: Local signer refused in production
- **WHEN** wallet-api boots with sponsorship enabled, `GIANO_DEPLOYMENT_CLASS=production` and a 32-byte hex key in
  `SPONSORSHIP_SIGNER_KEY_REF`, and `GIANO_KEY_CUSTODY` is unset or empty
- **THEN** it refuses to start

### Requirement: A measured TEE may hold the production sponsorship key
With `GIANO_KEY_CUSTODY=tee` and `GIANO_ENVIRONMENT=reference`, a `production` wallet-api SHALL accept a local key in `SPONSORSHIP_SIGNER_KEY_REF`. The value states that wallet-api runs inside a measured trusted execution environment, where the operator creates the key and passes it to wallet-api, so the key never leaves it unencrypted. wallet-api does not create the key. An empty value SHALL count as unset. Any other value, and `tee` on any other environment, SHALL be refused.

#### Scenario: Local signer inside a TEE
- **WHEN** wallet-api boots with `GIANO_ENVIRONMENT=reference`, `GIANO_DEPLOYMENT_CLASS=production`, a 32-byte hex key in `SPONSORSHIP_SIGNER_KEY_REF` and `GIANO_KEY_CUSTODY=tee`
- **THEN** it starts and signs sponsorships with the local key

#### Scenario: TEE custody on one of Giano's own environments
- **WHEN** wallet-api boots with `GIANO_KEY_CUSTODY=tee` and any `GIANO_ENVIRONMENT` other than `reference`
- **THEN** it refuses to start, naming `GIANO_KEY_CUSTODY`

#### Scenario: Unknown custody value
- **WHEN** wallet-api boots with `GIANO_KEY_CUSTODY=vm`
- **THEN** it refuses to start, naming `GIANO_KEY_CUSTODY`
