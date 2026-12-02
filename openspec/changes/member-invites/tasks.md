## 1. Tenant switch and storage (wallet-api)

- [x] 1.1 Migration: `tenants.member_invites` (default off); `pending_additions.kind`, `label` and `invite_token_hash`; `claim_code` made nullable, with a check that requires exactly one of the code and the token hash.
- [x] 1.2 Add `memberInvites` (`enabled`, `ttlSeconds` between 1 hour and 30 days, default 7 days) to the tenant field schema, the platform `PATCH`, the tenant view and the tenant history. The tenant admin API cannot write it.
- [x] 1.3 Return `tenant.memberInvites` from `GET /v1/me`.
- [x] 1.4 Add `PENDING_INVITE_MAX_OPEN_PER_USER` (default 20) to `config.ts`.
- [x] 1.5 Tests: the platform patch with `If-Match` and the history record; the tenant key refused; defaults; the migration on existing pending additions.

## 2. Invites in wallet-api

- [x] 2.1 `POST /v1/wallet/pending-additions` with `{ kind: "invite", label }`:
  - session binding, and refusal with `403 invites-not-enabled`;
  - label validation;
  - a 32-byte token, stored as its sha256 hash;
  - the deadline from `ttlSeconds`;
  - the separate cap (`429`);
  - a `pending-opened` audit record with `kind: "invite"`.
- [x] 2.2 Claim and fill accept `{ inviteToken }` (exactly one of token and code), with a lookup by hash and tenant. Claim returns the label. Fill spends the token and restarts the deadline at the fill time, and keeps every existing check.
- [x] 2.3 `POST /v1/wallet/pending-additions/invite/status` (no session, ceremony rate limit), which returns only the state.
- [x] 2.4 `GET /v1/wallet/pending-additions?kind=invite`, which lists the session user's open and filled invites, with device, browser, provider and public key.
- [x] 2.5 Completion names the credential after the invite's label. Decline with reason `cancelled` closes an open invite.
- [x] 2.6 Tests:
  - the full flow, with no session for the member;
  - a token on another tenant;
  - a spent token;
  - expiry, and the deadline restarted at fill;
  - cancel, then a claim;
  - completion refused without the owner on-chain;
  - registration refusing an invite challenge;
  - the cap;
  - the status answers;
  - the token never stored or logged.
- [x] 2.7 Regenerate the OpenAPI document, and update the wallet-api README.

## 3. SDK (wallet-core, wallet-kit, connector)

- [x] 3.1 wallet-core: client calls for creating, listing and cancelling invites, the claim and fill with a token, and the status.
- [x] 3.2 wallet-kit host: the `giano_inviteMember` consent request. It refuses with `4200 invites-not-enabled` before consent when the tenant has invites off, `4001` on reject, and otherwise returns `{ inviteUrl, expiresAt }`.
- [x] 3.3 wallet-kit management controller: a `pendingInvites` list, `createInvite`, `approveInvite` (the same `applyOwnerChange` and completion as level 0) and `cancelInvite`.
- [x] 3.4 wallet-kit helpers: `inviteUrl`, `inviteTokenFromUrl`, and `joinFromInvite(token)`, which claims, creates the passkey, fills, and polls the status.
- [x] 3.5 connector: the `giano_inviteMember` method and its types pass through the provider.
- [x] 3.6 Unit tests for each (the connector has no unit-test suite; the e2e in 5.2 drives `inviteMember` through it), and changesets (wallet-core, wallet-kit and connector minor).

## 4. Wallet and console UI

- [x] 4.1 wallet-web: the invite consent screen, with the dApp origin, the label and the warning.
- [x] 4.2 wallet-web: a "Pending members" section in Manage, with label, device, browser, provider, time, fingerprint, the warning, approve and decline.
- [x] 4.3 wallet-web: the join screen for `#invite=` links. It reads and clears the fragment, creates the passkey, then shows who the invite is for (the label comes with the claim), the fingerprint and the status. It marks the device after approval only on the device that set up the passkey; elsewhere a used link says so. A link whose token does not parse says the link is not valid.
- [x] 4.4 paymaster-admin: the member-invites switch and lifetime in the tenant page and editor, with the risk statement.

## 5. End-to-end coverage and docs

- [x] 5.1 Test dApp: a button that sends `giano_inviteMember` with a label and logs the result.
- [x] 5.2 e2e:
  - a platform admin turns invites on;
  - the admin invites from the dApp, then closes the dApp page;
  - a second browser joins from the link, closes the page, and opens the link again later;
  - the admin returns, sees the pending member and approves;
  - the member signs in and transacts.
- [x] 5.3 e2e refusals: invites off (no consent screen, `4200`), invites turned off with an invite open, cancel then join, a spent link opened in another browser (the used-link warning), a decline, and a token on the other tenant. An expired invite is covered by the wallet-api tests (2.6), because an e2e run cannot age an invite past its one-hour minimum.
- [x] 5.4 Docs: the level-1 deviations in `specs/WALLET-MANAGEMENT-REQUIREMENTS.md` (WM-19, WM-20, WM-21, WM-39, WM-40), and member invites in `specs/INTEGRATION.md` (delivering the link, what the token is, and the risk the tenant accepts).
- [ ] 5.5 Run the wallet-api, wallet-kit, wallet-core and connector tests, the typecheck, lint and e2e, then open the stack's PRs on top of the PS-1 stack.
