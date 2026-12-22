# platform-console-sponsorship-signer Specification

## Purpose

Lets platform admins see the active sponsorship signer and its registration on each chain, check a key, switch the
signer and read its history, through the platform API and paymaster-admin.

## Requirements

### Requirement: Platform admins can read the sponsorship signer
`GET /v1/platform/sponsorship-signer` SHALL return the active signer (kind, KMS key ARN, address, version, and
whether it is stored or from the environment), its health, the registration of its address on each sponsoring chain
(yes, no or unknown), and the local key's address when wallet-api has one. With none stored, the version SHALL be 0.
It SHALL require a platform admin session.

#### Scenario: Signer registered on one chain only
- **WHEN** the stored KMS signer's address is a signer on chain 8453's paymaster and not on chain 84532's
- **THEN** the response reports chain 8453 as registered and chain 84532 as not registered

#### Scenario: Environment's signer before the first switch
- **WHEN** no signer is stored and the environment names a local key
- **THEN** the response gives the local key's address as the active signer, from the environment, with version 0

#### Scenario: Stored signer
- **WHEN** a platform admin has switched the signer
- **THEN** the response gives the stored signer, its version, and who changed it and when

#### Scenario: No session
- **WHEN** the route is called without a platform admin session
- **THEN** it is refused with 401

### Requirement: The view says why no signer is active
With no active signer, `GET /v1/platform/sponsorship-signer` SHALL say why: the environment names no signer, or KMS
does not give the address of the key the environment names.

#### Scenario: No signer configured
- **WHEN** no signer is stored and the environment names none
- **THEN** the response gives no active signer, and says that sponsorship is not configured

#### Scenario: Environment's key unavailable
- **WHEN** no signer is stored, `SPONSORSHIP_SIGNER_KEY_REF` names a KMS key, and KMS does not give that key's address
- **THEN** the response gives no active signer, and says that the environment's key is unavailable

### Requirement: The view says when the previous signer can be removed
The signer view SHALL give the signer that the last switch replaced, with the time after which its address can be
removed from the paymasters: the switch time plus the largest allowed `SPONSORSHIP_VALIDITY_SECONDS` (1800 seconds)
plus one minute, whatever value the replicas use now. It SHALL take the
newest switch whose replaced address differs from the active address, and SHALL never give the active address as the
previous signer.

#### Scenario: After a switch
- **WHEN** a platform admin switched the signer at 12:00
- **THEN** the view gives the previous signer's address and 12:31 as the time after which it can be removed

#### Scenario: Validity lowered after a switch
- **WHEN** a platform admin switched the signer at 12:00 while replicas issued authorisations valid for 1800 seconds,
  and `SPONSORSHIP_VALIDITY_SECONDS` was then lowered to 180
- **THEN** the view still gives 12:31 as the time after which the previous signer can be removed

#### Scenario: The active key saved again
- **WHEN** the active address is 0xB after a switch from 0xA at 12:00, and a platform admin saves the same key again at
  13:00
- **THEN** the view gives 0xA as the previous signer with 12:31 as its removal time, and never gives 0xB

#### Scenario: Only switches to the same address
- **WHEN** every switch in the history kept the address that it replaced
- **THEN** the view gives no previous signer

### Requirement: Platform admins can check a key before a switch
`POST /v1/platform/sponsorship-signer/check` SHALL take the same body as a switch and run the same checks. It SHALL
return the key's address, whether the key signed the probe, and the key's registration on each sponsoring chain. It
SHALL store nothing.

#### Scenario: New key not registered yet
- **WHEN** a platform admin checks a KMS key that signs the probe and is not a signer on any paymaster
- **THEN** the response gives the key's address, a passed probe, and each chain as not registered, and the stored
  signer does not change

### Requirement: Platform admins can switch the sponsorship signer
`PUT /v1/platform/sponsorship-signer` SHALL replace the stored signer with a KMS key, named by its key ARN, or with the
local key. It SHALL require `If-Match` with the current version (428 without it, 412 for another version). It SHALL
refuse with 400 an unknown field, a key reference that is not a KMS key ARN, and the local key when wallet-api has none.
It SHALL work wherever platform routes exist, except in a TEE install (`GIANO_KEY_CUSTODY=tee`), where it SHALL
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

### Requirement: The first switch needs the address of the environment's key
On the first switch, when the environment names a KMS key and KMS does not give that key's address,
`PUT /v1/platform/sponsorship-signer` SHALL refuse the switch with 503 and the code `environment-signer-unavailable`,
and store nothing. Otherwise the history would lose the key that signed until then.

#### Scenario: First switch while KMS does not give the environment key's address
- **WHEN** no signer is stored, `SPONSORSHIP_SIGNER_KEY_REF` names a KMS key, and a platform admin switches the signer
  while KMS does not give that key's address
- **THEN** the switch is refused with 503 and `environment-signer-unavailable`, saying to try again, and no signer and
  no history entry are stored

### Requirement: Every switch is recorded
Each switch SHALL be added to the history with the platform admin and the session.
`GET /v1/platform/sponsorship-signer/history` SHALL list the changes, newest first.

#### Scenario: History after a switch
- **WHEN** a platform admin switches the signer
- **THEN** the history's newest entry is an `update` with the admin, the session, and the signer before and after

### Requirement: A switch to a KMS key is checked before it is stored
Before it stores a KMS key, wallet-api SHALL check that the key signs the probe within its deadline, and that its
address is a signer on every sponsoring chain that answers. When a check fails, it SHALL refuse the switch with 422,
naming the reason or each such chain, and store nothing. A sponsoring chain that does not answer SHALL NOT refuse the
switch, and the response SHALL list it as unconfirmed.

#### Scenario: Valid switch
- **WHEN** a platform admin switches to a KMS key that signs the probe and is a signer on every sponsoring chain, with
  the current version
- **THEN** the signer is stored with a new version, the history gains an `update` entry with the admin and the
  session, and the next sponsorship request on any replica is signed with the new key

#### Scenario: Key not registered on a chain
- **WHEN** a platform admin switches to a KMS key whose address is not a signer on chain 8453's paymaster
- **THEN** the switch is refused with 422 naming chain 8453 and its paymaster, and the stored signer does not change

#### Scenario: Key the service may not use
- **WHEN** a platform admin switches to a KMS key that wallet-api's role may not sign with
- **THEN** the switch is refused with 422 saying that the key did not sign the probe, and the stored signer does not
  change

#### Scenario: Chain unreachable during the switch
- **WHEN** a platform admin switches to a KMS key that is a signer on every reachable chain, and chain 84532 does not
  answer
- **THEN** the switch is stored, the response lists chain 84532 as unconfirmed, and chain 84532 is not sponsored until
  the address is confirmed there

### Requirement: The console shows and switches the sponsorship signer
paymaster-admin SHALL have a *Sponsorship signer* tab for platform admins. It SHALL show the active signer, its health,
its registration on each chain with a way to the *Paymaster* tab, the previous signer with its removal time, and the
history. A platform admin SHALL be able to check a key, see its address, and switch to it after a confirmation that
names both addresses. Every switch SHALL report its outcome on the page and in the browser console.

#### Scenario: Previous signer not yet removable
- **WHEN** the previous signer's removal time has not passed
- **THEN** the tab warns that removing its address from a paymaster can fail operations already in progress

#### Scenario: A switch refused by wallet-api
- **WHEN** a switch is refused (a check failed, a version conflict or the session ended)
- **THEN** the tab shows wallet-api's message, and nothing is reported as switched

#### Scenario: A switch whose outcome is unknown
- **WHEN** a switch gets no answer, or an error status that does not prove a refusal (a 5xx other than 503
  `environment-signer-unavailable`)
- **THEN** the tab says on the page, until the next switch, that the signer may already be switched and to refresh
  before switching again, and reports the switch neither as refused nor as done

#### Scenario: Not configured
- **WHEN** no signer is stored and the environment names none
- **THEN** the tab says that sponsorship is not configured and offers the switch form

#### Scenario: Environment's key unavailable
- **WHEN** no signer is stored, the environment names a KMS key, and KMS does not give that key's address
- **THEN** the tab says that the environment's KMS key is unavailable, not that sponsorship is not configured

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
