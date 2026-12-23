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

### Requirement: Passkeys are named so a picker can tell them apart
A passkey added to an existing wallet SHALL be named after that wallet, shortened: `<brand> · 0xABCD…1234`, where
the brand is the tenant's `branding.name`. A wallet's first passkey SHALL be created with the brand alone, and SHALL
NOT carry the date. Once its wallet address is known, the wallet SHALL ask the browser to rename it to the wallet
name through the WebAuthn Signal API, for that passkey's user handle only, when the browser offers the API. A missing
API or a failed rename SHALL NOT fail or delay the connect. An application SHALL NOT set a passkey's name.

#### Scenario: Passkey added from another device
- **WHEN** a second device creates its passkey through a claim
- **THEN** the passkey's name carries the joined wallet's shortened address

#### Scenario: First passkey in a browser with the Signal API
- **WHEN** a connect creates a new wallet in a browser that offers `PublicKeyCredential.signalCurrentUserDetails`
- **THEN** the passkey is created named after the brand, and the wallet then signals the name
  `<brand> · 0xABCD…1234` for that passkey's user handle

#### Scenario: First passkey in a browser without the Signal API
- **WHEN** a connect creates a new wallet in a browser without the Signal API
- **THEN** the passkey is named after the brand alone and the connect succeeds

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
