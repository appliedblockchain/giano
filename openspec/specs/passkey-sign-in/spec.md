# passkey-sign-in Specification

## Purpose
Defines how a connect without a session signs in, so a device signs in with the passkey it holds rather than with the passkeys of the user its browser last knew, and how new passkeys are named.

## Requirements

### Requirement: A discoverable sign-in is bound to no user
wallet-api SHALL issue, on request, a sign-in challenge bound to no user, list no credentials with it, and accept any non-removed credential of the tenant against it. It SHALL refuse such a challenge for registration.

#### Scenario: The device last knew another user
- **WHEN** a device whose stored user is someone else signs in with a discoverable challenge
- **THEN** the session is for the passkey's own user and wallet

### Requirement: Ceremony options say nothing about a user without the admin key
To a caller without the tenant's admin key, wallet-api's ceremony options SHALL NOT say whether an external user id has a user, nor name any of its credentials: the status, the body apart from the challenge, and the user data read SHALL be the same for a known and an unknown id, for every kind of challenge. A caller with the tenant's admin key SHALL get the user's active credential ids and whether the user exists. A registration for an external user id that already has a user SHALL be refused when the registration is verified. The wallet SHALL decide whether a connect signs in or creates a wallet from the session, the user's choice and what the device remembers, and SHALL NOT need wallet-api to name a user's credentials to sign in.

#### Scenario: A known and an unknown id
- **WHEN** a caller without the admin key asks for options on an open-registration tenant, once for an id that has passkeys and once for an id nobody uses
- **THEN** both answers have the same status and the same body apart from the challenge, with `userExists` false and no credential ids

#### Scenario: A returning user with no session
- **WHEN** a device known to hold a passkey connects with no session and no choice
- **THEN** it signs in with whichever passkey the device holds, and no passkey or wallet is created

#### Scenario: A new wallet never reuses an id
- **WHEN** the stock wallet creates a new wallet
- **THEN** it registers under a fresh random external user id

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
With a session, a connect SHALL sign in with the session's credential and wallet, whatever stored user applies, unless the
user chose another passkey or a new account on the connect screen. A connect whose user chose a new account SHALL create one
under a new external user id, and SHALL replace the session only once the new passkey is registered.

#### Scenario: Session present
- **WHEN** a device with a session connects and the user continues with the account signed in
- **THEN** the session's passkey signs, and the application gets that account

#### Scenario: Create a new account with a session
- **WHEN** a device with a session connects and the user chooses "Create a new account"
- **THEN** a new passkey and account are created under a new external user id, and the device is signed in to the new account

#### Scenario: The new passkey is cancelled
- **WHEN** a user with a session chooses "Create a new account" and cancels the passkey prompt
- **THEN** the session and its account are unchanged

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
signing in with a passkey, creating a new account, or using another passkey. It SHALL show the leading action first and
emphasised, and a neutral Cancel. Without a session, signing in SHALL lead unless the application asked to create an
account. Each action SHALL do what its label says.

#### Scenario: A device known to hold a passkey
- **WHEN** a device known to hold a passkey opens a connect without a session
- **THEN** the emphasised action reads "Sign in with my passkey" and the secondary one "Create a new account"

#### Scenario: A device that never signed in here
- **WHEN** a device with no session and no passkey mark opens a connect
- **THEN** "Sign in with my passkey" is shown first and emphasised, and "Create a new account" second

#### Scenario: A session
- **WHEN** a device with a session opens a connect and the application sent no hint
- **THEN** "Continue with this account" is shown first and emphasised, followed by "Use another passkey" and "Create a new
  account"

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

### Requirement: The connect screen says which account is signed in
With a session, the stock wallet's connect screen SHALL show the account signed in, by the name of its passkey when it has
one and its shortened address. When the account cannot be read in time, the screen SHALL say so and still offer every
action. A session that wallet-api refuses SHALL be treated as none.

#### Scenario: Someone else's session
- **WHEN** a user opens a connect in a browser where another user is signed in
- **THEN** the screen shows that user's passkey name and shortened address, and offers to create a new account

#### Scenario: wallet-api does not answer
- **WHEN** the account signed in cannot be read
- **THEN** the screen says that it could not be checked, and the user can continue

#### Scenario: An ended session
- **WHEN** wallet-api refuses the stored session
- **THEN** the screen offers signing in and creating an account, and does not offer to continue

### Requirement: An application can guide the choice of account
A connect SHALL accept two optional values from the application: `loginHint`, the wallet address it expects, and `prompt`,
`select_account` or `create`. The connector SHALL take both as options and with a single request, where the request's values
win. With `prompt=create`, `loginHint` SHALL be ignored.

#### Scenario: The expected account is signed in
- **WHEN** `loginHint` is the address of the account signed in
- **THEN** the screen leads with "Continue with this account"

#### Scenario: Another account is signed in
- **WHEN** `loginHint` is not the address of the account signed in
- **THEN** the screen reads "You're signed in with a different account" before any passkey prompt, and leads with "Use another
  passkey"

#### Scenario: No session
- **WHEN** `loginHint` is sent and there is no session
- **THEN** the screen leads with "Sign in with my passkey"

#### Scenario: A new user
- **WHEN** `prompt` is `create`, with or without a session
- **THEN** the screen leads with "Create a new account", and an account that is signed in is named

#### Scenario: Choose an account
- **WHEN** `prompt` is `select_account` and there is a session
- **THEN** the screen reads "Choose an account" and emphasises no action

### Requirement: Account hints never decide
`loginHint` and `prompt` SHALL change only the order, the emphasis and the messages of the wallet's screens. Every action
SHALL stay available, and neither value SHALL reach the wallet-core provider. An invalid value SHALL be ignored and SHALL NOT
fail the connect; the connector SHALL warn in the console without printing it. A wallet host SHALL ignore both values unless
the wallet enables account selection.

#### Scenario: The user decides otherwise
- **WHEN** `prompt` is `create` and the user continues with the account signed in
- **THEN** the application gets that account's address

#### Scenario: Invalid values
- **WHEN** an application sends a `loginHint` that is not an address and an unknown `prompt`
- **THEN** the connect behaves as with neither

#### Scenario: A bring-your-own wallet that did not enable it
- **WHEN** an application sends hints to a wallet whose host did not enable account selection
- **THEN** its connect behaves as with neither, and no new kind of request reaches its screens

### Requirement: The user hears about an unexpected account before the application
When a connect with a `loginHint` gives another account, the wallet SHALL tell the user before it answers the application,
grants it access or sends it any event. It SHALL offer to try another passkey, to continue with that account, and to cancel.
It SHALL NOT ask when the user continued with an account the connect screen already called a different one.

#### Scenario: The wrong passkey
- **WHEN** the application expects account A and the user picks a passkey of account B
- **THEN** the wallet reads "This isn't the account the app expected" with both accounts, and the application has heard nothing

#### Scenario: Try again
- **WHEN** the user chooses "Try again" and picks a passkey of account A
- **THEN** the application gets account A

#### Scenario: Continue anyway
- **WHEN** the user chooses "Continue with this account"
- **THEN** the application gets account B

#### Scenario: Cancel
- **WHEN** the user cancels
- **THEN** the application gets the error 4001 and has no access to any account
