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
The wallet origin SHALL offer a single sign-in that lets the browser list every passkey the device holds for it, and SHALL sign in to the wallet the chosen passkey is bound to. Because that sign-in cannot create a passkey, the signed-out view SHALL also offer creating a new wallet (`createWallet()`). After a sign-in, a logout or a session ended by wallet-api, the wallet SHALL drop any account a provider still holds, and an owner change SHALL be signed only from the account of the signed-in wallet.

#### Scenario: A new user
- **WHEN** a user with no passkey opens the signed-out wallet origin
- **THEN** "Create a new wallet" creates a passkey and a wallet

#### Scenario: Switching wallets
- **WHEN** a user changes an owner on wallet X, logs out, signs in with a passkey of wallet Y and adds a passkey
- **THEN** the owner change is signed from wallet Y's account

#### Scenario: A passkey added from another device
- **WHEN** a device signs in with a passkey it created through a claim
- **THEN** it signs in to the wallet that passkey joined, through the same sign-in as any other passkey
