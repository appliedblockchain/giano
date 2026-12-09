## Why

Adding a passkey to a wallet is a real-time ceremony today. The authorising device opens a pending addition, a claim code that lives five minutes takes the new device to it, both devices show a fingerprint, and the user compares them before the authorising device signs (WM-19 to WM-21). That suits one person adding their own second device.

It does not suit an organisation whose wallet is shared by its team. A new member registers with the tenant's app. The wallet's admin may not be reachable for days, so the admin and the member are never online together. The tenant accepts a lower level of assurance for this flow: the admin approves a passkey without a live fingerprint comparison (PS-3).

## What Changes

- **Security levels for adding a passkey.** Level 0 is today's real-time flow, and stays the default for every tenant. Level 1 adds **member invites**. A platform admin turns it on per tenant, with a new tenant field `memberInvites: { enabled, ttlSeconds }`.
- **The admin invites from the tenant's app.** The dApp sends a new provider request, `giano_inviteMember`, with a display-only `label` such as "Maria (maria@…)".
  - The wallet opens, and the admin, signed in, confirms.
  - wallet-api opens an invite: a pending addition of kind `invite`, bound to the admin's session, user and wallet as WM-19 requires. It carries a 256-bit single-use token and expires after the tenant's `ttlSeconds` (7 days by default, at most 30).
  - The dApp receives `{ inviteUrl, expiresAt }`. It never receives the owner set, any name, or the outcome.
- **The platform delivers the invite.** The tenant's app emails `inviteUrl` (`https://<wallet origin>/#invite=<token>`) to the member. The token alone identifies the invite, on that tenant's wallet origin only. wallet-api stores only its hash.
- **The member sets up a passkey from the link**, at any time before the invite expires. It uses the existing claim and fill steps, with the token in place of the claim code. The passkey stays inert: it is not an owner, it gets no session, and the token is spent. The member's join screen shows the fingerprint, and then whether the passkey is waiting, approved, declined or expired.
- **The admin approves later.** The admin's wallet lists the invites waiting for approval, with the label, the member's device, browser and passkey provider, the time it was set up, and the fingerprint. A plain warning says that approving gives the member full control of the wallet.
  - Approving uses today's add-owner step: the admin's passkey signs `addOwnerPublicKey` on every served chain, sponsored as wallet management.
  - wallet-api confirms the owner on-chain before it binds the passkey to the wallet's user, with the label as its name.
  - The admin can also decline, or cancel an invite that no one has used yet.
- **After approval, the member signs in** with the passkey through the normal discoverable sign-in, as the wallet's user.
- **Documented deviations at level 1 only**, recorded in `specs/WALLET-MANAGEMENT-REQUIREMENTS.md`. Level 0 is unchanged and keeps every one of them.
  - WM-19: an invite lives for days and is reached by a token, not a code typed within minutes.
  - WM-20 and WM-21: the fingerprint is shown on both sides, and comparing it out of band is advised but not enforced. This is the residual risk the tenant accepts: someone who gets a passkey in front of the admin, for example with a stolen invite link, becomes an owner if the admin approves it.
  - WM-39 and WM-40: `giano_inviteMember` takes a label from the app and returns the invite link to it. It is a separate request from the management interface, which still accepts nothing and returns nothing.
- **Unchanged:** the management interface (WM-39, WM-40), level 0, and the G1 and G39 fixes. An invite needs the admin's session. Joining issues no session and no credential, and only the admin's on-chain signature adds an owner.

## Capabilities

### New Capabilities

- `wallet-member-invites`: level-1 member invites. It covers:
  - the tenant switch;
  - `giano_inviteMember`;
  - the invite token and its lifetime;
  - joining from the link;
  - the admin's pending list, approval, decline and cancel;
  - the member's status;
  - the audit trail;
  - the limits;
  - what stays inert and what a dApp may learn.

### Modified Capabilities

- `tenant-administration`: `PATCH /v1/platform/tenants/:slug` also accepts `memberInvites`.
- `platform-console-tenants`: the tenant editor shows and edits `memberInvites`.

## Impact

- `services/wallet-api`:
  - a migration: `tenants.member_invites`, and on `pending_additions` the columns `kind`, `label` and `invite_token_hash`, plus `credentials.name` filled from the label at completion;
  - `routes/wallet-management.ts`, `routes/platform-tenants.ts`, `services/tenants.ts`, `config.ts`, `GET /v1/me`;
  - OpenAPI, the README and tests.
- `packages/wallet-core`: the wallet-api client calls for invites.
- `packages/wallet-kit`:
  - the `giano_inviteMember` consent request in the host;
  - `createInvite`, `pendingInvites`, `approveInvite` and `cancelInvite` on the management controller;
  - `inviteUrl`, `inviteTokenFromUrl` and `joinFromInvite`.

  It needs a changeset (minor).
- `packages/connector`: `giano_inviteMember` passes through the provider, with its types. It needs a changeset (minor).
- `services/wallet-web`: the invite consent screen, a "Pending members" section in Manage, and the join screen for `#invite=` links.
- `services/paymaster-admin`: the member-invites switch in the tenant editor.
- `e2e`:
  - the full flow, with the admin offline between the invite and the approval, then the member signing in;
  - the refusals: invites off, an expired, declined or cancelled invite, a spent token, and a token on another tenant;
  - a test dApp button for `giano_inviteMember`.
- Specs: `specs/WALLET-MANAGEMENT-REQUIREMENTS.md` (the level-1 deviations) and `specs/INTEGRATION.md` (how a platform sends invites, and the risk it accepts).
- Dependencies: this builds on the PS-1 stack (#337 to #368), which is not merged yet. The migration takes the next free number at merge.
