## Context

Adding a passkey is a pending addition (`pending_additions`, `routes/wallet-management.ts`), with this life cycle:

1. The authorising device opens a slot with its session: `POST /v1/wallet/pending-additions`.
2. The new device resolves an 8-character claim code to a `pending-addition` challenge (`…/claim`). It then deposits an inert passkey (`…/claim/fill`), which sets the slot to `filled`.
3. The authorising device polls (`GET …/:id`), shows the fingerprint, and signs `addOwnerPublicKey` across chains with `applyOwnerChange`.
4. `…/:id/complete` reads the chain and binds the passkey to the slot's user.
5. `…/:id/decline` closes the slot. Its reason tells a decline from a cancel.

Slots live 5 minutes (`PENDING_ADDITION_TTL_SECONDS`, at most 1800) and are capped per user (`PENDING_ADDITION_MAX_OPEN_PER_USER`). Every step goes to `wallet_management_log`.

In wallet-kit, the host turns provider requests into consent requests (`requests.ts`, `host.ts`). The management controller drives the add-device flow. PS-2 added `pairingUrl` and `claimCodeFromUrl`.

See proposal.md for why level 1 exists.

## Goals / Non-Goals

**Goals:**
- An admin and a member who are never online together can add the member's passkey to the admin's wallet.
- Nothing becomes an owner without the admin's passkey signature, and nothing grants a session before that.
- Level 0 behaves exactly as today, for every tenant, including those with invites on.

**Non-Goals:**
- Members with their own Giano user who also act on an org wallet. That would need users with several wallets. A member joins the wallet's user, as a second device does today.
- Sending email, or any notification. The tenant's app delivers the link, and learns nothing back from Giano except the link.
- Telling the dApp when an invite is approved. WM-40 still holds for outcomes. The tenant learns it when the member signs in.
- Contract changes. The admin acts twice, to invite and to approve, because an owner can only be added by an existing owner's signature over a key that exists.

## Decisions

### D1. An invite is a pending addition of kind `invite`

The invite reuses the table, the life cycle, the fill step, `applyOwnerChange`, the completion that reads the chain, and the audit log. The migration adds to `pending_additions`:
- `kind text NOT NULL DEFAULT 'device' CHECK (kind IN ('device','invite'))`;
- `label text`;
- `invite_token_hash text UNIQUE`.

`claim_code` becomes nullable: an invite has none, and a check constraint requires exactly one of `claim_code` and `invite_token_hash`.

A separate invites table was the alternative. It would duplicate the fill and completion logic, which is the security-relevant part, and two copies would drift.

### D2. A 256-bit token, hashed, in the URL fragment

A claim code is about 40 bits, which is enough for 5 minutes under a rate limit, but not for days. The invite token is 32 random bytes (256 bits) in base64url. wallet-api:
- returns it once;
- stores `sha256(token)`;
- looks it up by hash together with the tenant resolved from the request's `Origin`, so a token is meaningless on another tenant.

`inviteUrl` is `<walletOrigin>/#invite=<token>`. A fragment never reaches a server or a proxy log, so the token reaches wallet-api only in request bodies. The status endpoint is a `POST` for the same reason.

### D3. Lifetime: the tenant's `ttlSeconds`, restarted at fill

The tenant field is `tenants.member_invites jsonb NOT NULL DEFAULT '{"enabled":false}'`, with `ttlSeconds` defaulting to 7 days and limited to between 1 hour and 30 days.
- An open invite expires `ttlSeconds` after creation.
- A fill sets the deadline to the fill time plus `ttlSeconds`, because the admin is the one who may be away. Otherwise a member who joins on day 6 would leave the admin one day.
- Expiry stays lazy, as today (`withExpiry`).

The alternative was one fixed deadline. It is simpler, but it fails the case the feature exists for.

### D4. Who turns it on: platform admins only

`memberInvites` is a tenant field. `PATCH /v1/platform/tenants/:slug` accepts it with `If-Match`, and the tenant history records it. A PATCH merges the fields it names onto the stored value, so turning invites off and on keeps the lifetime. The console's tenant editor shows it with the risk statement. The tenant's admin key cannot change it.

Turning invites off stops the invites already open: wallet-api refuses claim, fill, status and the admin's reads of an invite with `403 invites-not-enabled`, and lists none, so no deadline restarts and none can be approved. Turning them on again restores the ones that did not expire. Completion stays open: it follows an approval already signed on-chain, and refusing it would leave an owner that can never sign in.

The alternative was a tenant-admin setting. It would let any tenant lower its users' assurance without Giano knowing. The ticket asks Giano to let the client choose, but per tenant, and as an opt-in.

### D5. `giano_inviteMember` is a separate request from the management interface

WM-39 and WM-40 forbid the management interface from taking parameters or returning data. Delivering the link is the point of an invite, so it gets its own provider request:
- The dApp sends `{ label }` and gets back `{ inviteUrl, expiresAt }`. It never gets owners, names or outcomes.
- The host checks `memberInvites.enabled`, which `GET /v1/me` now returns under `tenant.memberInvites`, before it shows the consent screen. So a tenant with invites off never asks the admin anything, and the dApp gets `4200 invites-not-enabled`.
- The connector passes the method through; it needs no logic, as for other wallet methods.
- A bring-your-own wallet gets the request through the same wallet-kit host.

The stricter alternative kept WM-39 and WM-40 intact: the admin types the label and shares the link from Manage. It was rejected because the tenant's app could not send the invite itself.

### D6. The label: display text, then the passkey's name

The label is 1 to 120 characters, trimmed, with no control or format characters (Unicode `Cc` and `Cf`, which include the bidi overrides) and no line or paragraph separators. React text rendering escapes it in the wallet. It is shown on the consent screen, in the pending list and in the audit log. It becomes `credentials.name` at completion, so the members of one wallet can be told apart, and the user can rename it. The label never feeds authorisation or matching (WM-11).

### D7. Joining reuses claim and fill with a token

`…/claim` and `…/claim/fill` take `{ inviteToken }` or `{ claimCode }`, exactly one of them.
- For a token, claim also returns the `label`, so the join screen can say "You've been invited as Maria (maria@…)".
- Fill spends the token by moving the slot to `filled`. Today's guarded update already refuses a second fill.
- Fill keeps every existing check: the challenge kind, its tenant and user binding, user verification, and the refusal of a credential that is already registered.

The member's join screen derives the fingerprint from the deposited key and shows it with "tell the admin these words if they ask". It then polls `POST …/invite/status`.

### D8. The admin's list and the approval

`GET /v1/wallet/pending-additions?kind=invite` returns the session user's open and filled invites. The management controller gains:
- a `pendingInvites` list, loaded with the owners;
- `createInvite(label)` for a wallet that invites from Manage. The stock wallet does not offer this; it is for bring-your-own wallets;
- `approveInvite(id)`: the same `applyOwnerChange` and completion as a level-0 addition, with the public key taken from the list;
- `cancelInvite(id)`: the existing decline with reason `cancelled`.

The approval screen shows the warning and the fingerprint. It does not ask for a fingerprint match. That is the documented deviation from WM-21.

### D9. Limits and rate limits

`PENDING_INVITE_MAX_OPEN_PER_USER` (default 20) counts the user's open and filled invites, separately from the level-0 cap. The count and the insert run in one transaction under a lock per user, so parallel requests cannot pass it. Claim, fill and status share the existing per-IP ceremony rate limit. Invite creation is limited by the session's own rate limits and the cap.

### D10. Signing in after approval needs nothing new

Completion binds the credential to the wallet's user, exactly as for a second device. The discoverable sign-in from PS-1 (#351) then finds it from the member's device. The member's join screen marks the device as holding a passkey once the status is `approved`, so the connect screen offers sign-in first.

## Risks / Trade-offs

- **[The admin approves a passkey they cannot verify]** This is the residual risk the tenant accepts. A stolen link, or a member's email account taken over, can put an attacker's passkey in front of the admin. → Mitigations:
  - the approval screen shows the label, device, browser, provider, time and fingerprint, with a plain warning;
  - single-use tokens make the real member's attempt fail visibly;
  - cancel and short lifetimes are available;
  - the integration guide tells tenants to deliver links only to the member and to confirm the fingerprint by another channel;
  - level 0 is the default.
- **[A hijacked admin session opens invites]** → An invite adds nothing on its own: approval needs the admin's passkey. The cap and the audit log bound and record it. What a user does to evict the holder of a session also closes the invites: removing a passkey declines the open and waiting invites of that user and wallet, and revoking sessions (sign out everywhere, or a tenant or platform admin's revocation) declines those of the users it reaches. Each is audited as `pending-cancelled` with the reason.
- **[Members share the wallet user's `externalUserId`]** A tenant that maps one Giano user to one person may confuse members. → Documented. Credentials carry the member's label as their name.
- **[The token reaches the tenant's app]** The tenant can join its own invite. → The tenant could already show the admin anything. The admin's approval is the control, and it is the same trust the tenant already holds over its users' sessions.
- **[An invite lifetime of days, against WM-19's minutes]** → It applies only to tenants a platform admin opted in, under the 30-day limit, with lazy expiry and cancel.
- **[The PS-1 stack is not merged]** → This change is planned on top of #368, and rebases when the stack merges. The migration takes the next free number.

## Migration Plan

1. The migration is additive:
   - `tenants.member_invites` (off for every tenant);
   - `pending_additions.kind` (default `device`), `label` and `invite_token_hash`;
   - `claim_code` made nullable, with a check that requires exactly one of the code and the token hash.

   Existing rows are level-0 slots and stay valid.
2. Deploy wallet-api, then the wallet origins. Until a platform admin turns invites on for a tenant, nothing changes for it.
3. Rollback: the previous wallet-api ignores the new columns. Open invites can't be claimed, because the old fill reads `claim_code` only. They expire unused. Level 0 still works, with one exception: the previous wallet-api counts every open slot toward the user's level-0 cap, invites included. Until they expire (up to the tenant's lifetime), open invites can stop that user adding their own device. Before a rollback, decline the open invites (`UPDATE pending_additions SET status = 'declined' WHERE kind = 'invite' AND status IN ('open', 'filled')`).

## Open Questions

- The defaults (a 7-day lifetime, at most 20 open invites per user) are first guesses. Either can change after the first tenant uses invites on dev, without changing the API.
