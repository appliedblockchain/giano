# app-sign-out Specification

## Purpose

Defines how an application ends the wallet session on its own sign-out, on this browser, and what it learns about the result,
so that the next person on a shared browser does not find the previous user's account signed in.

## Requirements

### Requirement: An application can end the wallet session on its own sign-out
The connector's `signOut()` SHALL disconnect the application and end the wallet session it connected with, on this browser. It
SHALL open no window and need no user gesture, and its request SHALL survive a navigation started right after the call. It SHALL
NOT end the user's sessions on other devices.

#### Scenario: The next person on a shared browser
- **WHEN** user A signs out of the application with `signOut()` and another person connects in the same browser
- **THEN** the connect screen asks them to sign in, and does not show A's account

#### Scenario: A wallet without account selection
- **WHEN** the wallet did not enable account selection, and a person with no passkey connects after a `signOut()`
- **THEN** the connect screen lets them create an account, and does not offer to continue the ended session

#### Scenario: Leaving the page at once
- **WHEN** the application calls `signOut()` and navigates away without waiting
- **THEN** the wallet session ends

#### Scenario: Another device
- **WHEN** a user with sessions on a laptop and a phone signs out of the application on the laptop
- **THEN** the phone's session still works

### Requirement: signOut says whether the session ended
`signOut()` SHALL disconnect the application in every case and SHALL NOT reject. It SHALL resolve with `ended: true` only when
wallet-api confirmed that the session the application connected with is over, and the user cannot have replaced it since in a
wallet window the application opened. After a failed request, another call SHALL try again. A connect that has not finished
SHALL NOT connect the application after `signOut()` or `disconnect()`.

#### Scenario: wallet-api cannot be reached
- **WHEN** the request fails
- **THEN** the application is disconnected, `signOut()` resolves with `ended: false`, and a second call sends the request again

#### Scenario: Signed in again in the management view
- **WHEN** the user signs in again in the wallet management view the application opened, closes the view, and the application
  calls `signOut()`
- **THEN** the new session ends, and `signOut()` resolves with `ended: true`

#### Scenario: Another account signed in by a connect that failed
- **WHEN** a connect signs in another account and then fails, or its window is closed
- **THEN** `signOut()` resolves with `ended: false`

#### Scenario: Signing out while a connect finishes
- **WHEN** the application calls `signOut()` after the user approved a connect that has not resolved yet
- **THEN** the connect rejects, and the application stays disconnected

#### Scenario: The handle could not be read at the connect
- **WHEN** wallet-api does not answer for the handle at a connect, and a later wallet window can read it
- **THEN** `signOut()` ends the session and resolves with `ended: true`

#### Scenario: An older wallet
- **WHEN** the wallet or wallet-api does not support sign-out handles
- **THEN** connecting works as before, and `signOut()` disconnects the application and resolves with `ended: false`

### Requirement: Disconnecting keeps the wallet session
`disconnect()` and the connector's `wallet_revokePermissions` SHALL NOT end the wallet session. A `signOut()` after either SHALL
still end it.

#### Scenario: Disconnect, then connect again
- **WHEN** an application calls `disconnect()` and the user connects again
- **THEN** the connect screen offers to continue with the account signed in

### Requirement: The sign-out handle can only end its own session
wallet-api SHALL give a session its sign-out handle on request, and SHALL store only the handle's hash. The handle SHALL NOT be
accepted as a session, and SHALL NOT end any other session. The wallet SHALL give it only to an application the user has
connected.

#### Scenario: Used as a session
- **WHEN** a handle is presented as a bearer token
- **THEN** the response is 401

#### Scenario: An application that is not connected
- **WHEN** an application without a connection grant asks the wallet for the handle
- **THEN** the request is refused with 4100, and no handle is given

### Requirement: The revocation endpoint reveals nothing
`POST /v1/sessions/revoke` SHALL take the handle as the form field `token`, after RFC 7009, with no session. It SHALL answer
`200` with the same body whether the handle is valid, unknown or already used, and `400` when there is none. It SHALL be
rate-limited by client IP address.

#### Scenario: Unknown or used handle
- **WHEN** an unknown handle, or one whose session has ended, is sent
- **THEN** the answer is the same as for a valid one, and no session changes
