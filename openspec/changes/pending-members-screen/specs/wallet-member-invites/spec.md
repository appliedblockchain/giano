## ADDED Requirements

### Requirement: An application can open the pending members
The wallet SHALL accept a provider request `giano_reviewPendingMembers` that opens only the member invites waiting for the
user's approval. It SHALL NOT need a session or a connected application: a signed-out user signs in first. A wallet host SHALL
refuse the request with code `4200`, and show no screen, unless the wallet enables it.

#### Scenario: One member waiting
- **WHEN** an application sends `giano_reviewPendingMembers` and one invite is filled
- **THEN** the wallet opens that member's review directly

#### Scenario: Several members waiting
- **WHEN** several invites are filled
- **THEN** the wallet lists each with a Review button, and the user can approve or decline each one

#### Scenario: No one waiting
- **WHEN** no invite is filled, and one is open that no one has used
- **THEN** the screen says that no one is waiting for approval, and does not show the open invite

#### Scenario: The invites cannot be read
- **WHEN** wallet-api does not answer with the invites
- **THEN** the screen says that they could not be read and offers to try again, and does not say that no one is waiting

#### Scenario: A member approved but not saved
- **WHEN** a filled invite's passkey is already an owner on-chain, because saving it to wallet-api failed after the approval
- **THEN** the screen offers to save it, signs nothing again, and does not offer to approve it a second time

#### Scenario: Signed out
- **WHEN** the user has no session
- **THEN** the screen offers sign-in, and then shows the members waiting

#### Scenario: A bring-your-own wallet that did not enable it
- **WHEN** the request reaches a wallet whose host did not enable it
- **THEN** it fails with code `4200`

### Requirement: The pending members request tells the application nothing
`giano_reviewPendingMembers` SHALL refuse any parameter, an invite's ID included, with code `4200`, and SHALL return nothing
when the user closes the screen. It SHALL NOT tell the application whether anyone was waiting or what the user decided.
`giano_openWalletManagement` SHALL NOT change.

#### Scenario: What the application learns
- **WHEN** the user approves a member and closes the screen
- **THEN** the request resolves with no data

#### Scenario: The user closes the window
- **WHEN** the user closes the wallet window instead of the screen
- **THEN** the application's call is rejected with code `4001`

#### Scenario: An invite's ID
- **WHEN** an application sends `giano_reviewPendingMembers` with the ID of an invite
- **THEN** it is refused with code `4200`, and no screen is shown
