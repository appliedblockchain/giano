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
one, except on a device with no passkey mark when the application hints that the user is new. Each action SHALL do
what its label says.

#### Scenario: A device known to hold a passkey
- **WHEN** a device known to hold a passkey opens a connect without a session
- **THEN** the emphasised action reads "Sign in with my passkey" and the secondary one "Create a new account"

#### Scenario: A device that never signed in here
- **WHEN** a device with no session and no passkey mark opens a connect, and the application sends no hint
- **THEN** "Sign in with my passkey" is shown first and emphasised, and "Create a new account" second

#### Scenario: A session
- **WHEN** a device with a session opens a connect
- **THEN** the primary action continues with the session's passkey, the alternative reads "Use another passkey"

## ADDED Requirements

### Requirement: An application may hint that the user is new
An application MAY send `[{ newUser: true }]` as the parameters of `eth_requestAccounts`. On a device with no session
and no passkey mark, the connect screen SHALL then show "Create a new account" first and emphasised, and "Sign in with
my passkey" second. The hint SHALL change only the order and the emphasis: both actions stay visible, and each does
the same as without the hint.

#### Scenario: A new user on an unknown device
- **WHEN** an application connects with `newUser: true` on a device with no session and no passkey mark
- **THEN** "Create a new account" is first and emphasised, and "Sign in with my passkey" is second

#### Scenario: A returning user who was hinted as new
- **WHEN** that user chooses "Sign in with my passkey"
- **THEN** they connect to their existing account and no passkey is created

#### Scenario: A device known to hold a passkey
- **WHEN** an application connects with `newUser: true` on a device with a passkey mark and no session
- **THEN** "Sign in with my passkey" stays first and emphasised

#### Scenario: A session
- **WHEN** an application connects with `newUser: true` on a device with a session
- **THEN** the screen is the same as without the hint

### Requirement: An invalid hint never blocks a connect
The wallet SHALL ignore a hint that is not an object whose `newUser` is exactly `true`, and SHALL ignore fields it does
not know. An application's parameters SHALL NOT choose how the connect signs in: only the user's action does.

#### Scenario: A malformed hint
- **WHEN** an application connects with `newUser: "yes"`, or with parameters that are not a list holding an object
- **THEN** the screen is the same as without a hint, and the connect can succeed

#### Scenario: An unknown field
- **WHEN** an application connects with `newUser: true` and a field the wallet does not know
- **THEN** the hint applies and the unknown field is ignored

#### Scenario: An application tries to choose for the user
- **WHEN** an application sends a connect choice in its parameters
- **THEN** the choice is ignored and the user's action decides

### Requirement: The connector sends the hint
The wagmi connector and the RainbowKit wallet SHALL accept an optional function that returns the hint, and SHALL call
it at each connect. When there is no function, or when it throws or returns anything but a valid hint, the connect
SHALL be sent without a hint.

#### Scenario: The value changes between connects
- **WHEN** the function returns `newUser: true` at the first connect and `newUser: false` at the second
- **THEN** the first connect carries the hint and the second does not

#### Scenario: The function throws
- **WHEN** the function throws
- **THEN** the connect is sent without a hint and no error reaches the application

#### Scenario: The function is asynchronous
- **WHEN** the function returns a promise
- **THEN** the connect is sent at once, without a hint
