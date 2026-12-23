# Spec Delta

## RENAMED Requirements

- FROM: `### Requirement: Passkeys are named so a picker can tell them apart`
- TO: `### Requirement: A new passkey is named after the brand and, when known, its user`

## MODIFIED Requirements

### Requirement: A new passkey is named after the brand and, when known, its user
A new passkey SHALL be named `<brand> · <name>` when a valid name is available for its user, else `<brand>` alone, where
the brand is the tenant's `branding.name`. The name comes from the application for a passkey created by its connect, and
from the invite's label for a passkey created from an invite. A passkey's name SHALL NOT contain the wallet's address or
the date, and the wallet SHALL NOT rename a passkey after it is created. Names need not be unique: passkeys of two wallets
of one user can have the same name.

#### Scenario: First passkey with an app-provided name
- **WHEN** the brand is "Portafino", the application provides "maria@example.com" and the user creates a wallet on connect
- **THEN** the passkey is named "Portafino · maria@example.com"

#### Scenario: First passkey in a browser with the Signal API
- **WHEN** a connect with no app-provided name creates a new wallet in a browser that offers
  `PublicKeyCredential.signalCurrentUserDetails`
- **THEN** the passkey is named after the brand alone, and the wallet does not signal another name

#### Scenario: First passkey in a browser without the Signal API
- **WHEN** a connect with no app-provided name creates a new wallet in a browser without the Signal API
- **THEN** the passkey is named after the brand alone and the connect succeeds

#### Scenario: Passkey created from an invite
- **WHEN** a member creates a passkey from an invite labelled "Maria"
- **THEN** the passkey is named `<brand> · Maria`

#### Scenario: Passkey added from another device
- **WHEN** a second device creates its passkey through a claim
- **THEN** the passkey is named after the brand alone

#### Scenario: Passkey added from Manage
- **WHEN** a signed-in user adds a passkey on the same device from Manage
- **THEN** the passkey is named after the brand alone

## ADDED Requirements

### Requirement: The user sees an app-provided passkey name before creation
When an application provides a valid name and the connect screen offers creating a wallet, the screen SHALL show the full
name the passkey will get before the user chooses. The wallet SHALL use an app-provided name only when its screen showed
it. A wallet host SHALL ignore app-provided names unless the wallet enables them. The wallet-core provider SHALL NOT take
a passkey's name from the params of a connect request.

#### Scenario: The name is shown
- **WHEN** a device without a session opens a connect with the name "maria@example.com" in the stock wallet
- **THEN** the screen shows "Portafino · maria@example.com" as the name of a new passkey

#### Scenario: The screen offers no creation
- **WHEN** an application provides a name and the connect screen offers no action that creates a wallet
- **THEN** the screen shows no passkey name

#### Scenario: A bring-your-own wallet that did not enable it
- **WHEN** an application provides a name to a wallet whose host did not enable app-provided names
- **THEN** a passkey created by the connect is named after the brand alone

#### Scenario: A bring-your-own wallet that forwards the application's params
- **WHEN** a wallet without the wallet-kit host forwards an application's connect params that contain a passkey name to the
  wallet-core provider
- **THEN** the provider ignores that name, and a new passkey gets the name that the wallet's own injection gives

### Requirement: An invalid app-provided name never blocks a connect
A name SHALL be a string of 1 to 120 characters after trimming, without control, formatting or line separator
characters. The connector SHALL leave out an invalid name and warn in the console without printing it. The wallet SHALL
apply the same check and treat an invalid name as none. An invalid name SHALL NOT fail or delay the connect.

#### Scenario: Hidden characters
- **WHEN** an application provides a name that contains a right-to-left override or a zero-width space
- **THEN** the connect continues, and a new passkey is named after the brand alone

#### Scenario: Too long
- **WHEN** an application provides a name of 121 characters
- **THEN** the connect continues, and a new passkey is named after the brand alone

#### Scenario: An application that skips the connector's check
- **WHEN** an invalid name reaches the wallet directly
- **THEN** the wallet ignores it and shows no name on the connect screen

### Requirement: Giano does not store the app-provided name
The wallet SHALL NOT send an app-provided name to wallet-api, write it to browser storage or log it. It reaches the
browser and the user's password manager only when a passkey is created with it.

#### Scenario: Registration
- **WHEN** a passkey named "Portafino · maria@example.com" is registered
- **THEN** no request to wallet-api contains "maria@example.com", and Manage shows the passkey as one with no name
