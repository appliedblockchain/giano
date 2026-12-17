# Spec Delta

## ADDED Requirements

### Requirement: A new passkey can be named as soon as it is created
When a connect creates a new wallet and the host enables it (`nameNewPasskeys`), the wallet SHALL show a step before
the application hears back, with a name field prefilled from where the passkey is stored and the device it was made
on. Saving SHALL rename the credential in the registry; skipping leaves it unnamed. A failed save SHALL NOT fail the
connect. A host that does not enable the step SHALL connect as before.

#### Scenario: Naming the first passkey
- **WHEN** a user creates a wallet from a connect in the stock wallet and saves the name "Work laptop"
- **THEN** the application receives the wallet address, and Manage lists the passkey as "Work laptop"

#### Scenario: Skipping
- **WHEN** the user presses Skip on the step
- **THEN** the application receives the wallet address and the passkey has no name

#### Scenario: A bring-your-own host
- **WHEN** a host created without `nameNewPasskeys` creates a wallet on connect
- **THEN** the connect returns the accounts without a created step

### Requirement: A new passkey that does not sync is flagged
The created step SHALL warn when the authenticator reported that the new passkey is not backed up: it exists only in
this browser or on this device, and the user should add a backup passkey from Manage once connected. It SHALL NOT
offer an action that opens Manage while the application's connect is waiting. When the backup state is not reported,
it SHALL make no claim about syncing.

#### Scenario: Saved to a Chrome profile
- **WHEN** a passkey whose authenticator reports it is not backed up is created on connect
- **THEN** the step shows the warning, which points to Manage for adding a backup, and no action that opens Manage

#### Scenario: Synced passkey
- **WHEN** a passkey reported as backed up by a known provider is created
- **THEN** the step says it is synced with that provider and shows no warning
