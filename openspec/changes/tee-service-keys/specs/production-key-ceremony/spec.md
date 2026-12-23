## ADDED Requirements

### Requirement: The service keys of a TEE install stay inside the TEE
`docs/key-ceremony.md` SHALL state this rule for a self-hosted TEE install (`GIANO_KEY_CUSTODY=tee`): the sponsorship
signer and the bundler executor keys are created inside the TEE, and never leave it unencrypted. The rule SHALL also cover
the install's own deployer key (`SELF_HOSTED=true`) when the install creates it there.

#### Scenario: Operator creates the keys of a TEE install
- **WHEN** an operator reads `docs/key-ceremony.md` to create the keys of a TEE install
- **THEN** it says which keys to create inside the TEE, and that they never leave it unencrypted

### Requirement: The TEE key rule names its limits
`docs/key-ceremony.md` SHALL name the keys that the TEE rule excludes: the canonical deployers, the Bootstrap Key and any
other role admin, and the platform admins' keys. It SHALL say that wallet-api only refuses a KMS key as the sponsorship
signer, and that the operator is responsible for the rest of the rule.

#### Scenario: Operator checks what wallet-api enforces
- **WHEN** an operator reads the TEE rule in `docs/key-ceremony.md`
- **THEN** it says which keys stay outside the TEE, and that wallet-api cannot check where a local key was created
