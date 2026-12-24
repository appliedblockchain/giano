## MODIFIED Requirements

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

## ADDED Requirements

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
