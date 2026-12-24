## MODIFIED Requirements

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

## ADDED Requirements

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
