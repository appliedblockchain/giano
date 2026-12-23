# passkey-identification Specification

## Purpose
Defines what the wallet shows to tell passkeys apart, and how a user signs in on the wallet origin.

## Requirements

### Requirement: The device and browser a passkey was added from are recorded
wallet-api SHALL record the device family and browser of the request that created a passkey, at registration and at the deposit of a passkey from another device, and SHALL carry them onto the bound credential. They SHALL be display only.

#### Scenario: A passkey added from an iPhone
- **WHEN** a second device using Safari on an iPhone deposits its passkey
- **THEN** the authorising device's consent and the owner list show it as "iPhone · Safari"

#### Scenario: Recorded before this change
- **WHEN** a passkey has no recorded device
- **THEN** the list shows it without one

### Requirement: The consent shows where a new passkey was reported to be created
The authorising device's consent SHALL show the device and browser a passkey from another device reported, when known, labelled as reported by the new device, beside the fingerprint. It SHALL NOT use them as the default name, because the new device's browser chooses them.

#### Scenario: Reported device
- **WHEN** the authorising device approves a passkey whose deposit came from an iPhone with Safari
- **THEN** the consent shows "Reported by the new device: iPhone · Safari", and the default name carries the date

### Requirement: One discoverable sign-in on the wallet origin
The wallet origin SHALL offer a single sign-in that lets the browser list every passkey the device holds for it, and SHALL sign in to the wallet the chosen passkey is bound to. Because that sign-in cannot create a passkey, the signed-out view SHALL also offer creating a new account (`createWallet()`). After a sign-in, a logout or a session ended by wallet-api, the wallet SHALL drop any account a provider still holds, and an owner change SHALL be signed only from the account of the signed-in wallet.

#### Scenario: A new user
- **WHEN** a user with no passkey opens the signed-out wallet origin
- **THEN** "Create a new account" creates a passkey and a wallet

#### Scenario: Switching wallets
- **WHEN** a user changes an owner on wallet X, logs out, signs in with a passkey of wallet Y and adds a passkey
- **THEN** the owner change is signed from wallet Y's account

#### Scenario: A passkey added from another device
- **WHEN** a device signs in with a passkey it created through a claim
- **THEN** it signs in to the wallet that passkey joined, through the same sign-in as any other passkey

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

### Requirement: The new passkey's name field looks editable
On the step shown after a passkey is created, the Stock Wallet SHALL show the name in a field with a visible border and
an edit icon, also when the name is prefilled. Activating the icon SHALL move the focus to the field. The icon SHALL
have an accessible name.

#### Scenario: A prefilled name
- **WHEN** the step opens with a prefilled name
- **THEN** the field shows its border and the edit icon before the user interacts with it

#### Scenario: Using the icon
- **WHEN** the user activates the edit icon
- **THEN** the name field has the focus and the user can type
