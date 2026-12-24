## Context

A member invite has no live comparison: the member may set up the passkey days before the admin reviews it. The fingerprint on
both screens is what lets the admin notice that someone else used the link. It works only if the two people talk.

## Goals / Non-Goals

**Goals:** a tenant that accepts the risk gets a review without a fingerprint; every other tenant sees no difference.

**Non-Goals:** changing level 0; letting the tenant change the option; replacing the check with another one.

## Decisions

### D1. An option of `memberInvites`, on unless false
It belongs to the invites and has the same owner: the platform admin, with `If-Match` and the tenant history. A stored value
without it, a value that does not parse and an older wallet-api all mean on. Only an explicit `false` turns it off. A PATCH
that does not name it keeps it, so turning invites off and on again changes nothing.

### D2. The setting of now applies, not the one at the time of the invite
Both screens read the current setting. If it is turned on while a member waits, the admin is asked to compare, and the member's
open screen shows the fingerprint at its next poll. Fixing the setting in each invite would leave a tenant that turns the check
back on with unchecked invites for weeks.

The admin's wallet reads the setting when the review opens. When the review showed no fingerprint, it reads it again before
the admin's passkey signs, and a check turned on meanwhile takes the admin back to the review, now with the fingerprint. If
the setting cannot be read when the review opens, the fingerprint is shown; if it cannot be read before signing, nothing is
added.

### D3. The member's screen learns it from the invite's status
The member has no session, so `/v1/me` cannot tell them. The status endpoint already answers whoever holds the token. It now
also says whether the check is on: a setting of the tenant, not something about the wallet's owners.

### D4. The kit keeps the fingerprint and adds a flag
`fingerprint` stays in both flow steps, with `fingerprintCheck` beside it. A bring-your-own wallet that does not know the flag
keeps showing the fingerprint, which is harmless.

### D5. A warning of its own
The usual warning tells the admin to confirm the fingerprint. With none on the screen, that would confuse. The second text keeps
the full-control sentence and tells the admin to approve only a member they invited, with details that look right.

### D6. A declined member is recorded as before
Declining still records `fingerprint-mismatch`, the reason that raises the WM-52 alert. A refused member matters as much with the
check off, and a new reason would need a change in the alerting.

### D7. The console sends only what the admin changed
A PATCH keeps what it does not name, so the editor sends each of the three fields only when it changed: a save after a 412
does not undo another admin's change. Turning invites on also sends a ticked check, so invites never go live without the
check the editor shows. The editor does not offer the switch when wallet-api does not send the option, since it would refuse
the field.

## Risks / Trade-offs

- **Whoever gets the link first can get full control.** With the check off, the admin cannot notice on their screen. The console,
  the integration guide and `WALLET-MANAGEMENT-REQUIREMENTS.md` say so. A link is still single-use, expires, can be cancelled, and
  adds nothing before the approval. The member who finds the link used is still told to warn the admin.
- **A rollback of wallet-api.** An older version refuses the unknown field when it reads the setting, and treats invites as off
  for a tenant that has it stored. So the option is stored only when it is off: a rollback closes the invites of the tenants that
  skip the check, and of no one else. A platform admin can turn them on again, with the check.

## Migration Plan

Deploy wallet-api before the console. No data changes.
