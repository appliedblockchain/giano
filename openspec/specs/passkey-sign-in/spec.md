# passkey-sign-in Specification

## Purpose
Defines how a connect without a session signs in, so a device signs in with the passkey it holds rather than with the passkeys of the user its browser last knew, and how new passkeys are named.

## Requirements

### Requirement: A discoverable sign-in is bound to no user
wallet-api SHALL issue, on request, a sign-in challenge bound to no user, list no credentials with it, and accept any non-removed credential of the tenant against it. It SHALL refuse such a challenge for registration.

#### Scenario: The device last knew another user
- **WHEN** a device whose stored user is someone else signs in with a discoverable challenge
- **THEN** the session is for the passkey's own user and wallet

### Requirement: A device that holds a passkey signs in with it
When there is no session and the device is known to hold a passkey, approving a connect SHALL ask the browser for any passkey it holds for the wallet origin, and SHALL connect to the wallet the chosen passkey is bound to. The screen SHALL offer creating a new wallet instead.

#### Scenario: Straight to the application after joining
- **WHEN** a device that joined a wallet connects from an application without signing in on the wallet origin first
- **THEN** it connects to the wallet it joined, with the passkey it holds, and no passkey or wallet is created

#### Scenario: Create a new wallet
- **WHEN** the user chooses to create a new wallet on a device whose stored user already has one
- **THEN** a new passkey and wallet are created under a new external user id

### Requirement: A device that never signed in can still use a held passkey
When nothing is known about the device, the screen SHALL offer signing in with a passkey the device holds, and the action labelled "Create a new account" SHALL create one, even when the device's stored user already has passkeys (a device whose passkey mark was forgotten).

#### Scenario: Create a new wallet on a device whose mark was forgotten
- **WHEN** a device with no session and no passkey mark, whose stored user has passkeys, chooses "Create a new account"
- **THEN** a new passkey and wallet are created under a new external user id, and no sign-in prompt is shown

#### Scenario: Returning user on a fresh browser
- **WHEN** a user whose passkey is synced to a fresh browser chooses to use a passkey they already have
- **THEN** they connect to their existing wallet

### Requirement: A session decides
With a session, a connect SHALL sign in with the session's credential and wallet, whatever choice or stored user applies.

#### Scenario: Session present
- **WHEN** a device with a session connects
- **THEN** no alternative is offered and the session's passkey signs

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

### Requirement: The connect screen names each action by its outcome
The stock wallet's connect screen SHALL label each action by what it does: continuing with the session's passkey,
signing in with a passkey, creating a new account, or using another passkey. It SHALL emphasise one action and show a
neutral Cancel. Without a session, signing in SHALL be the emphasised action and creating a new account the secondary
one. Each action SHALL do what its label says.

#### Scenario: A device known to hold a passkey
- **WHEN** a device known to hold a passkey opens a connect without a session
- **THEN** the emphasised action reads "Sign in with my passkey" and the secondary one "Create a new account"

#### Scenario: A device that never signed in here
- **WHEN** a device with no session and no passkey mark opens a connect
- **THEN** "Sign in with my passkey" is shown first and emphasised, and "Create a new account" second

#### Scenario: A session
- **WHEN** a device with a session opens a connect
- **THEN** the primary action continues with the session's passkey, the alternative reads "Use another passkey"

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
