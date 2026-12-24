## Why

When an admin reviews a member invite, the wallet asks them to confirm the passkey's fingerprint with the member by another
channel. For some organisations this is a call nobody makes: the step confuses their users and gives no protection when it is
skipped. They deliver the links themselves and accept the risk. Ticket G68.

## What Changes

- `memberInvites` has a new option, `fingerprintCheck`, on by default. Only a platform admin can change it, and the tenant
  history records it.
- With it off, the member sees no fingerprint, and neither does the admin. The admin still sees the member's label, the
  device, the passkey provider, the time and a warning about full control, and still approves with their passkey.
- The console has the option next to member invites, with its risk.
- With it on, nothing changes. Adding a device in real time keeps its fingerprint comparison either way.

## Capabilities

### Modified Capabilities

- `wallet-member-invites`: the option, what each screen shows, and the documented risk.
- `tenant-administration`: the field in the tenant's settings.
- `platform-console-tenants`: the option in the editor and on the tenant page.

## Impact

- `services/wallet-api`: the setting, `/v1/me`, the invite status, the OpenAPI document. No migration: the setting is a JSON
  column, and a stored value without the option means on.
- `packages/wallet-core`, `packages/wallet-kit`: the option reaches the flows, with a second warning text.
- `services/wallet-web`, `services/paymaster-admin`: the screens.
