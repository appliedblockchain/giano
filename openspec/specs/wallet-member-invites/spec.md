# wallet-member-invites Specification

## Purpose
Defines security level 1 for adding a passkey to a wallet: an admin invites a member from the tenant's app, the tenant delivers the invite link, the member sets up a passkey at any time, and the admin approves it later. It also defines the limits, what stays inert until approval, and what the tenant's app may learn.

## Requirements

### Requirement: Member invites are off unless a platform admin turns them on
A tenant SHALL have a `memberInvites` setting of `{ enabled, ttlSeconds, fingerprintCheck }`. `enabled` SHALL default to `false`. `ttlSeconds` SHALL default to 604800 (7 days), and SHALL lie between 3600 and 2592000. `fingerprintCheck` SHALL default to `true`, also for a value stored without it. Only a platform admin SHALL be able to change it, through `PATCH /v1/platform/tenants/:slug`. Each change SHALL be recorded in the tenant history. A tenant with `enabled: false` SHALL behave exactly as before this change: today's real-time flow (level 0) is its only way to add a passkey.

#### Scenario: A new tenant
- **WHEN** a platform admin creates a tenant without `memberInvites`
- **THEN** the tenant has `memberInvites.enabled` false, and every invite request for it is refused

#### Scenario: Turned off with invites open
- **WHEN** a platform admin turns member invites off while a tenant's user has invites open or waiting
- **THEN** claim, fill and status for those invites are refused with `403 invites-not-enabled`, the admin's wallet lists none, and no deadline restarts
- **AND** when invites are turned on again, the invites that did not expire work as before

#### Scenario: Turned off and on again
- **WHEN** a platform admin sends `{ memberInvites: { enabled: false } }` and later `{ memberInvites: { enabled: true } }`
- **THEN** the stored `ttlSeconds` is kept

#### Scenario: The tenant cannot turn it on itself
- **WHEN** a request with the tenant's admin key tries to change `memberInvites`
- **THEN** no endpoint accepts it

### Requirement: The admin invites a member from the tenant's app
The wallet SHALL accept a provider request `giano_inviteMember` with params `[{ label }]`. `label` SHALL be 1 to 120 characters of text with no control or format characters (Unicode `Cc`, `Cf`) and no line or paragraph separators, and SHALL be used only for display.
- When the tenant has member invites off, the wallet SHALL refuse the request before it shows any consent screen, with error code `4200` and reason `invites-not-enabled`.
- Otherwise the wallet SHALL show a consent screen. It SHALL name the dApp's origin and the label, and say in plain words that the person who uses the invite can become an owner with full control of the wallet once the admin approves them.
- When the admin rejects, the request SHALL fail with code `4001`.
- When the admin confirms, the request SHALL return `{ inviteUrl, expiresAt }`.

The request SHALL NOT be the management interface. Opening the management interface SHALL still accept no parameters and return nothing (WM-39, WM-40).

#### Scenario: Invite and receive the link
- **WHEN** a dApp on a tenant with member invites on sends `giano_inviteMember` with label "Maria (maria@example.com)", and the signed-in admin confirms
- **THEN** the dApp receives an `inviteUrl` of the form `<wallet origin>/#invite=<token>` and an `expiresAt` equal to the tenant's `ttlSeconds` from now

#### Scenario: Invites off
- **WHEN** a dApp sends `giano_inviteMember` on a tenant with member invites off
- **THEN** no consent screen is shown, and the request fails with code `4200` and reason `invites-not-enabled`

### Requirement: An invite is bound to the admin's session and carries a single-use token
`POST /v1/wallet/pending-additions` with `{ kind: "invite", label }` SHALL require a session.
- It SHALL refuse with `403 invites-not-enabled` when the session's tenant has member invites off.
- It SHALL take the tenant, the user and the wallet from the session, never from the request.
- It SHALL generate a token of 32 random bytes, encoded as base64url, and return it once with the invite's `id` and `expiresAt`. It SHALL store only a hash of the token.

The token SHALL identify the invite only together with the tenant whose origin presents it. The `inviteUrl` SHALL carry the token in the URL fragment.

#### Scenario: The token is not stored
- **WHEN** an invite is created
- **THEN** the database holds a hash of the token and not the token, and no response other than the create returns it

#### Scenario: A token on another tenant
- **WHEN** a token issued on tenant A is presented on tenant B's wallet origin
- **THEN** it is refused as unknown

### Requirement: Open invites are limited per user
wallet-api SHALL refuse a new invite with `429 too-many-pending` when the user already holds `PENDING_INVITE_MAX_OPEN_PER_USER` invites that are open or waiting for approval (20 by default), also when the requests arrive in parallel. Removing a passkey SHALL decline the open and waiting invites of that user and wallet, and revoking sessions SHALL decline those of the users it reaches. Invites SHALL NOT count toward the level-0 limit on open pending additions, and level-0 additions SHALL NOT count toward this one.

#### Scenario: At the limit
- **WHEN** a user with 20 invites open or waiting creates another
- **THEN** the response is `429 too-many-pending`

### Requirement: The member sets up a passkey from the link, and it stays inert
The existing claim and fill steps SHALL accept an `inviteToken` in place of a `claimCode`, exactly one of the two. The claim step SHALL issue a `pending-addition` challenge bound to the invite's tenant and user. It SHALL return the wallet address and the label, and SHALL NOT return anything else about the wallet's owners.

A successful fill SHALL store the passkey's public key, credential ID, device, browser and passkey provider in the invite. It SHALL move the invite to `filled`, and it SHALL spend the token. A filled invite's passkey SHALL NOT:
- be an owner;
- be a credential of any user;
- be usable to sign in;
- be returned with a session.

On fill, the invite's deadline SHALL become the fill time plus the tenant's `ttlSeconds`, so the admin has a full period to approve. A token that has been spent, or whose invite is expired, declined (cancelled included) or consumed, SHALL be refused with a reason the member can act on (WM-23).

#### Scenario: Join with no admin present
- **WHEN** a member opens the invite link days after the admin created it, before it expires, and creates a passkey
- **THEN** the invite is `filled`, the passkey is not an owner and not a credential, and no session is issued

#### Scenario: The token is used twice
- **WHEN** a second browser presents a token whose invite is already filled
- **THEN** it is refused with `409 pending-already-filled`, and the first passkey is kept

#### Scenario: Registration cannot use an invite
- **WHEN** a challenge issued by the invite claim step is submitted to `/v1/webauthn/registration/verify`
- **THEN** it is refused, as for any `pending-addition` challenge

### Requirement: The member can see where their passkey stands
`POST /v1/wallet/pending-additions/invite/status` with `{ inviteToken }` SHALL return only the invite's state and whether the tenant's fingerprint check is on. The state is `open`, `waiting` (filled), `approved` (consumed), `declined` (declined or cancelled by the admin) or `expired`. It SHALL NOT require a session and SHALL NOT return owners, labels of other passkeys or any other data. Its rate limits SHALL be the claim steps' limits. The token travels in the body, never in a URL.

#### Scenario: After the admin approves
- **WHEN** the member's join screen asks for the status of an invite the admin approved
- **THEN** the answer is `approved`, and the member can sign in with the passkey

### Requirement: The admin sees the invites waiting for them
`GET /v1/wallet/pending-additions?kind=invite` SHALL require a session. It SHALL list the session's user's invites that are open or filled, newest first. Each SHALL have:
- its `id`, `label`, status, creation time and deadline;
- for a filled invite, the passkey's device, browser and passkey provider, the time it was set up, and its public key, from which the wallet derives the fingerprint.

The admin's wallet SHALL show the filled ones as waiting for approval, with the warning that approving gives full control of the wallet, and, unless the tenant skips the fingerprint check, the fingerprint with advice to compare it with the member by another channel.

#### Scenario: A filled invite in the admin's wallet
- **WHEN** the admin opens Manage after a member filled an invite
- **THEN** the invite is listed as waiting, with its label, device, browser, provider, time and fingerprint, and offers approve and decline

### Requirement: Only the admin's on-chain signature makes the member an owner
Approving SHALL use the existing add-owner step: the admin's passkey signs `addOwnerPublicKey` for the invite's public key on every served chain, sponsored as wallet management. The existing completion step SHALL bind the passkey to the invite's user only after it reads the chain and finds that key among the owners (WM-15). Completion SHALL set the credential's name to the invite's label, and the user MAY rename it later. Declining SHALL refuse the passkey and close the invite. Cancelling SHALL close an open invite and spend its token; it is recorded as `pending-cancelled`, and the invite's state reads `declined`. Each of these SHALL be idempotent and audited.

#### Scenario: Approve
- **WHEN** the admin approves a filled invite and the transaction lands on every served chain
- **THEN** the key is an owner on-chain, the passkey is a credential of the admin's user named after the label, and the invite is `consumed`

#### Scenario: Completion without the owner on-chain
- **WHEN** the completion step is called for a filled invite whose key is not an owner on-chain
- **THEN** it is refused, and no credential is bound

#### Scenario: Cancel before use
- **WHEN** the admin cancels an open invite and the member then opens the link
- **THEN** the claim is refused with `409 pending-declined`

### Requirement: After approval the member signs in as the wallet's user
Once completion has bound the passkey, the member SHALL sign in with it through the normal discoverable sign-in. The session SHALL be for the wallet's user and wallet. `/v1/me/credentials` SHALL list the member's passkey with its name.

#### Scenario: The member's first sign-in
- **WHEN** the member signs in with the approved passkey from the device that set it up
- **THEN** the session's wallet is the admin's wallet, and transactions the member signs are accepted on-chain

### Requirement: Every invite step is recorded
The wallet-management log SHALL record:
- each invite created, as `pending-opened` with `kind: "invite"` and the label;
- each claim and fill, with device, browser and provider;
- each approval, decline, cancel and expiry.

Each record SHALL name the invite's ID, and SHALL never hold the token.

#### Scenario: The audit trail of one invite
- **WHEN** an invite is created, filled and approved
- **THEN** the log holds `pending-opened` (kind `invite`), `pending-filled` and `owner-added` records for its ID, with no token

### Requirement: Level 1's residual risk is documented
`specs/WALLET-MANAGEMENT-REQUIREMENTS.md` SHALL record the level-1 deviations from WM-19, WM-20, WM-21, WM-39 and WM-40, and SHALL state that level 0 keeps each of them. `specs/INTEGRATION.md` SHALL tell a tenant:
- how to deliver `inviteUrl`: to the member only, not logged, and not sent to analytics;
- that the token identifies the invite and not the member;
- that anyone who uses a link before the member can put their passkey in front of the admin;
- that the admin approves without a live fingerprint check, and should confirm the fingerprint with the member by another channel;
- what it accepts by skipping the fingerprint check: whoever submits a passkey first gets full control if the admin approves, and the admin's screen does not show it.

#### Scenario: A tenant reads the integration guide
- **WHEN** a tenant considers member invites
- **THEN** the guide states the risk it accepts and how to deliver invites safely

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
`giano_openWalletManagement` SHALL still accept no parameter and return nothing.

#### Scenario: What the application learns
- **WHEN** the user approves a member and closes the screen
- **THEN** the request resolves with no data

#### Scenario: An invite's ID
- **WHEN** an application sends `giano_reviewPendingMembers` with the ID of an invite
- **THEN** it is refused with code `4200`, and no screen is shown

### Requirement: The connector keeps the wallet's own screens open for as long as the user needs
For `giano_reviewPendingMembers` and `giano_openWalletManagement`, sent through the provider's function or through `request`,
the connector SHALL set no timeout. A call for a screen that is already open SHALL bring its window to the front and settle
with the first call. A call for one of these screens that the wallet refuses because another request is open SHALL NOT close
the window.

#### Scenario: The user closes the window
- **WHEN** the user closes the wallet window instead of the screen
- **THEN** the application's call is rejected with code `4001`

#### Scenario: Asked for again while open
- **WHEN** the application calls `reviewPendingMembers()` while that screen is open
- **THEN** the wallet window comes to the front, and both calls resolve when the user closes the screen

#### Scenario: The other screen is open
- **WHEN** the application calls `openWalletManagement()` while the pending members are open
- **THEN** that call is rejected, and the pending members stay open

### Requirement: A tenant can skip the fingerprint check on member invites
With `memberInvites.fingerprintCheck` false, neither the member's screen nor the admin's review SHALL show the fingerprint or
mention it. The review SHALL still show the label, the device, the passkey provider, the time the passkey was set up and a
warning that approving gives full control, and approving SHALL still need the admin's passkey. The real-time flow (level 0)
SHALL keep its fingerprint comparison whatever this setting says.

#### Scenario: The member waits
- **WHEN** a member sets up a passkey from an invite of a tenant with the check off
- **THEN** their screen says that it waits for the admin's approval and shows no fingerprint

#### Scenario: The admin approves
- **WHEN** the admin reviews that member
- **THEN** the review shows the member's details and the full-control warning, shows no fingerprint, and adds the passkey only
  after the admin's own passkey signs

#### Scenario: The check is on
- **WHEN** the tenant has not turned the check off
- **THEN** both screens show the fingerprint and the admin is told to confirm it, as before

#### Scenario: Adding a device in real time
- **WHEN** a user of a tenant with the check off adds a passkey from a second device
- **THEN** both devices show the fingerprint to compare

### Requirement: The fingerprint check follows the tenant's current setting
The setting at the time of the review SHALL apply, not the one when the invite was made. The admin's wallet SHALL read it when
the review opens and, when the review showed no fingerprint, again before the admin's passkey signs. The member's waiting
screen SHALL follow it too.

#### Scenario: Turned on while a member waits
- **WHEN** a platform admin turns the check on while a member's screen waits
- **THEN** the member's screen shows the fingerprint, and the admin's review asks to compare it

#### Scenario: Turned off while a member waits
- **WHEN** a platform admin turns the check off while a member waits and the admin's Manage page is already open
- **THEN** the review the admin opens next shows no fingerprint, like the member's screen

#### Scenario: Turned on while the review is open
- **WHEN** a platform admin turns the check on after the review opened without a fingerprint, and the admin approves
- **THEN** nothing is signed, and the review shows the fingerprint and asks to compare it

#### Scenario: The setting cannot be read
- **WHEN** wallet-api does not answer with the setting
- **THEN** a review that opens shows the fingerprint, and an approval of a review without one adds nothing
