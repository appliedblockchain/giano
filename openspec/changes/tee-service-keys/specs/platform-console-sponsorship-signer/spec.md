## MODIFIED Requirements

### Requirement: Platform admins can check a key before a switch
`POST /v1/platform/sponsorship-signer/check` SHALL take the same body as a switch and run the same checks. It SHALL
return the key's address, whether the key signed the probe, and the key's registration on each sponsoring chain. It
SHALL store nothing. In a TEE install (`GIANO_KEY_CUSTODY=tee`), it SHALL refuse every key with the switch's 409
`environment-chooses-signer`, and SHALL NOT call KMS or a chain.

#### Scenario: New key not registered yet
- **WHEN** a platform admin checks a KMS key that signs the probe and is not a signer on any paymaster
- **THEN** the response gives the key's address, a passed probe, and each chain as not registered, and the stored
  signer does not change

#### Scenario: Check in a TEE install
- **WHEN** a platform admin of an install with `GIANO_KEY_CUSTODY=tee` checks a KMS key or the local key
- **THEN** the check is refused with 409 `environment-chooses-signer`, saying that the environment chooses the key in a
  TEE, and wallet-api probes no key

### Requirement: The console shows and switches the sponsorship signer
paymaster-admin SHALL have a *Sponsorship signer* tab for platform admins. It SHALL show the active signer, its health,
its registration on each chain with a way to the *Paymaster* tab, the previous signer with its removal time, and the
history. Outside a TEE install, a platform admin SHALL be able to check a key, see its address, and switch to it after a
confirmation that names both addresses. Every switch SHALL report its outcome on the page and in the browser console.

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
- **WHEN** no signer is stored and the environment of an install outside a TEE names none
- **THEN** the tab says that sponsorship is not configured and offers the switch form

#### Scenario: Environment's key unavailable
- **WHEN** no signer is stored, the environment names a KMS key, and KMS does not give that key's address
- **THEN** the tab says that the environment's KMS key is unavailable, not that sponsorship is not configured

### Requirement: The console allows a switch in a self-hosted install outside a TEE
In an install with `GIANO_ENVIRONMENT=reference` and no `GIANO_KEY_CUSTODY`, the *Sponsorship signer* tab SHALL let the
admin check a key and switch to it, as in any other environment. In a TEE install, it SHALL disable the whole form (the
kind, the key ARN, the check and the switch), and SHALL give the TEE as the reason. The rest of the tab SHALL still
show the active signer, its health and its registration on each chain.

#### Scenario: Tab in a self-hosted install outside a TEE
- **WHEN** a platform admin of an install with `GIANO_ENVIRONMENT=reference` and no `GIANO_KEY_CUSTODY` opens the tab
- **THEN** the admin can check a key and switch to it

#### Scenario: Tab in a TEE install
- **WHEN** a platform admin of an install with `GIANO_KEY_CUSTODY=tee` opens the tab
- **THEN** every field and button of the form is disabled, the tab gives the TEE as the reason, and it still shows the
  active signer
