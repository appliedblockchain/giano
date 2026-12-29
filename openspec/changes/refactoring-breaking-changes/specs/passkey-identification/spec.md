# Spec Delta

## MODIFIED Requirements

### Requirement: A new passkey can be named as soon as it is created
When a connect creates a new wallet and the host declares the `created` screen, the wallet SHALL show a step before
the application hears back, with a name field prefilled from where the passkey is stored and the device it was made
on. Saving SHALL rename the credential in the registry; skipping leaves it unnamed. A failed save SHALL NOT fail the
connect. A host that does not declare the screen SHALL connect as before.

#### Scenario: Naming the first passkey
- **WHEN** a user creates a wallet from a connect in the stock wallet and saves the name "Work laptop"
- **THEN** the application receives the wallet address, and Manage lists the passkey as "Work laptop"

#### Scenario: Skipping
- **WHEN** the user presses Skip on the step
- **THEN** the application receives the wallet address and the passkey has no name

#### Scenario: A bring-your-own host
- **WHEN** a host that did not declare the `created` screen creates a wallet on connect
- **THEN** the connect returns the accounts without a created step
