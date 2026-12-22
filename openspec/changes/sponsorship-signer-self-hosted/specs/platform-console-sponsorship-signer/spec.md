# Spec Delta

## ADDED Requirements

### Requirement: A TEE install refuses a switch and a key check
With `GIANO_KEY_CUSTODY=tee`, `PUT /v1/platform/sponsorship-signer` and `POST /v1/platform/sponsorship-signer/check` SHALL
refuse every valid body with 409 and the code `tee-key-custody`. The message SHALL give the TEE as the reason, and say to
change the key inside the TEE and restart wallet-api. They SHALL store nothing and call no key service.

#### Scenario: Switch to a KMS key in a TEE install
- **WHEN** a platform admin of a TEE install asks to switch to a KMS key
- **THEN** the switch is refused with 409 and `tee-key-custody`, KMS is not called, and nothing is stored

#### Scenario: Switch to the local key in a TEE install
- **WHEN** a platform admin of a TEE install asks to switch to the local key
- **THEN** the switch is refused with 409 and `tee-key-custody`, and nothing is stored

#### Scenario: Key check in a TEE install
- **WHEN** a platform admin of a TEE install checks a KMS key
- **THEN** the check is refused with 409 and `tee-key-custody`, and KMS is not called

### Requirement: The signer view shows TEE key custody
`GET /v1/platform/sponsorship-signer` SHALL say whether the install keeps its keys in a TEE. In a TEE install, it SHALL
give the environment's local key as the active signer with version 0, and no previous signer, also when the database holds
a stored signer.

#### Scenario: TEE install
- **WHEN** a platform admin of a TEE install reads the signer
- **THEN** the response gives the local key's address as the active signer, from the environment, and TEE key custody

#### Scenario: TEE install with a signer stored earlier
- **WHEN** a platform admin reads the signer of a TEE install whose database holds a stored signer
- **THEN** the response gives the local key from the environment, not the stored signer, and gives no previous signer

#### Scenario: Install outside a TEE
- **WHEN** a platform admin of an install without `GIANO_KEY_CUSTODY=tee` reads the signer
- **THEN** the response gives no TEE key custody

### Requirement: The console explains why a TEE install cannot switch
In a TEE install, the *Sponsorship signer* tab SHALL show the active signer, its health and its registration on each chain.
It SHALL say that the keys stay inside the TEE and that the operator changes the key there, and SHALL NOT let the admin
send a check or a switch.

#### Scenario: Tab in a TEE install
- **WHEN** a platform admin of a TEE install opens the *Sponsorship signer* tab
- **THEN** the tab gives the TEE as the reason, and the check and the switch are not available

#### Scenario: Tab in a self-hosted install outside a TEE
- **WHEN** a platform admin of an install with `GIANO_ENVIRONMENT=reference` and no `GIANO_KEY_CUSTODY` opens the tab
- **THEN** the admin can check a key and switch to it, as in any other environment

## MODIFIED Requirements

### Requirement: Platform admins can switch the sponsorship signer
`PUT /v1/platform/sponsorship-signer` SHALL replace the stored signer with a KMS key, named by its key ARN, or with the
local key. It SHALL require `If-Match` with the current version (428 without it, 412 for another version). It SHALL
refuse with 400 an unknown field, a key reference that is not a KMS key ARN, and the local key when wallet-api has none.
It SHALL work in every environment with platform routes, except in a TEE install.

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
