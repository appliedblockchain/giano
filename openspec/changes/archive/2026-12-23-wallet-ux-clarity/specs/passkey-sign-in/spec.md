# Spec Delta

## MODIFIED Requirements

### Requirement: A device that never signed in can still use a held passkey
When nothing is known about the device, the screen SHALL offer signing in with a passkey the device holds, and the action labelled "Create a new account" SHALL create one, even when the device's stored user already has passkeys (a device whose passkey mark was forgotten).

#### Scenario: Create a new wallet on a device whose mark was forgotten
- **WHEN** a device with no session and no passkey mark, whose stored user has passkeys, chooses "Create a new account"
- **THEN** a new passkey and wallet are created under a new external user id, and no sign-in prompt is shown

#### Scenario: Returning user on a fresh browser
- **WHEN** a user whose passkey is synced to a fresh browser chooses to use a passkey they already have
- **THEN** they connect to their existing wallet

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
