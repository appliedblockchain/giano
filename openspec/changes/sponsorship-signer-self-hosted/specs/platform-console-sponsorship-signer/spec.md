# Spec Delta

## ADDED Requirements

### Requirement: The console allows a switch in a self-hosted install outside a TEE
In an install with `GIANO_ENVIRONMENT=reference` and no `GIANO_KEY_CUSTODY`, the *Sponsorship signer* tab SHALL let the
admin check a key and switch to it, as in any other environment. In a TEE install, it SHALL NOT let the admin send a
switch, and SHALL give the TEE as the reason.

#### Scenario: Tab in a self-hosted install outside a TEE
- **WHEN** a platform admin of an install with `GIANO_ENVIRONMENT=reference` and no `GIANO_KEY_CUSTODY` opens the tab
- **THEN** the admin can check a key and switch to it

#### Scenario: Tab in a TEE install
- **WHEN** a platform admin of an install with `GIANO_KEY_CUSTODY=tee` opens the tab
- **THEN** the switch is not available, and the tab gives the TEE as the reason

## MODIFIED Requirements

### Requirement: Platform admins can switch the sponsorship signer
`PUT /v1/platform/sponsorship-signer` SHALL replace the stored signer with a KMS key, named by its key ARN, or with the
local key. It SHALL require `If-Match` with the current version (428 without it, 412 for another version). It SHALL
refuse with 400 an unknown field, a key reference that is not a KMS key ARN, and the local key when wallet-api has none.
It SHALL work in every environment with platform routes, except in a TEE install (`GIANO_KEY_CUSTODY=tee`), where it SHALL
refuse every switch with 409.

#### Scenario: Concurrent switch
- **WHEN** two platform admins switch the signer with the same version
- **THEN** one switch is stored and the other is refused with 412

#### Scenario: Switch in a self-hosted install
- **WHEN** a platform admin of an install with `GIANO_ENVIRONMENT=reference`, `GIANO_CONSOLE_DOMAIN` set and no
  `GIANO_KEY_CUSTODY` switches to a KMS key that passes the checks
- **THEN** the signer is stored, and the next sponsorship request on any replica is signed with the new key, with no
  restart

#### Scenario: Alias ARN
- **WHEN** a platform admin switches to a KMS alias ARN
- **THEN** the switch is refused with 400, saying that a key ARN is required

#### Scenario: No local key
- **WHEN** a platform admin asks to switch to the local key, and wallet-api has no local key, for example in a
  production-class deployment
- **THEN** the switch is refused with 400, because wallet-api has no local key

#### Scenario: Switch in an environment with no admin app
- **WHEN** the route is called on an install with `GIANO_ENVIRONMENT=reference` and no `GIANO_CONSOLE_DOMAIN`
- **THEN** it answers 404, because no platform route is registered there, and nothing is stored

#### Scenario: Local key in a production TEE install
- **WHEN** a platform admin of a production-class install with `GIANO_KEY_CUSTODY=tee` and a local key asks to switch
  to the local key
- **THEN** the switch is refused with 409, because of the TEE and not because of the deployment class

#### Scenario: Switch to a KMS key in a TEE install
- **WHEN** a platform admin of an install with `GIANO_KEY_CUSTODY=tee` asks to switch to a KMS key
- **THEN** the switch is refused with 409, saying that the environment chooses the key in a TEE, and nothing is stored
