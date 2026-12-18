# Spec Delta

## MODIFIED Requirements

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

## ADDED Requirements

### Requirement: The connect screen names each action by its outcome
The stock wallet's connect screen SHALL label each action by what it does: continuing with the session's passkey,
signing in with a passkey, creating a new wallet, or using another passkey. It SHALL emphasise one action and show a
neutral Cancel. Without a session, signing in SHALL be the emphasised action and creating a new wallet the secondary
one. The decisions behind the actions SHALL be unchanged.

#### Scenario: A device known to hold a passkey
- **WHEN** a device known to hold a passkey opens a connect without a session
- **THEN** the emphasised action reads "Sign in with my passkey" and the secondary one "Create a new wallet"

#### Scenario: A device that never signed in here
- **WHEN** a device with no session and no passkey mark opens a connect
- **THEN** "Sign in with my passkey" is shown first and emphasised, and "Create a new wallet" second

#### Scenario: A session
- **WHEN** a device with a session opens a connect
- **THEN** the primary action continues with the session's passkey, the alternative reads "Use another passkey"
