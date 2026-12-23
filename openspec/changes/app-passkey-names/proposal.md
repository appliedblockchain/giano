# Proposal

## Why

The password manager shows a new passkey as `<brand> · 0xABCD…1234`. Users do not recognise the address, and expect
something like their email (ticket G65, from the Portafino UX review). Today the name can only be set per tenant.

## What Changes

- **No address in the name.** A new passkey's name never contains the wallet address. The wallet no longer renames a
  first passkey after its address.
- **An app-provided name per user.** The application can give the connector a name for the user, such as their email. A
  passkey created by that connect is named `<brand> · <name>`. The brand always comes first, and the application cannot
  remove or change it.
- **The user sees the name first.** The connect screen shows the full passkey name before the user creates the passkey.
- **Brand alone otherwise.** Without a valid app-provided name, the passkey is named after the tenant's brand.
- **Validation.** A name is 1 to 120 characters, without control, formatting or line separator characters: the rule
  that invite labels already follow. An invalid name is ignored with a console warning, and the connect continues.
- **Passkeys added later.** A passkey created from an invite is named `<brand> · <invite label>`. One added from Manage or
  from another device is named after the brand alone, because Giano does not store the app-provided name.

This reverses one decision of `passkey-naming-ux` (PR #460): "An application SHALL NOT set a passkey's name". The brand
prefix and the name on the connect screen address its reason, a misleading name set by a compromised front end.

No breaking change. Existing passkeys keep their names.

Accepted cost: without the address, the passkeys of two wallets of one user can have the same name. The user may then pick
the wrong wallet when signing in, and must connect again with the other passkey.

Not in this change:

- storing the app-provided name in wallet-api or in the browser;
- renaming existing passkeys;
- a part of the name that tells two wallets of one user apart;
- the name the user gives a passkey in Manage, which stays separate;
- the words and layout of the connect screen (G64, G66), apart from the new name line.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `passkey-sign-in`: how a new passkey is named, and what an application may provide.

## Impact

- `@appliedblockchain/giano-connector`: a new optional provider option. Minor.
- `@appliedblockchain/giano-wallet-kit`: the naming rule, validation, a new field on the connect request and a host
  option. Minor.
- `@appliedblockchain/giano-wallet-core`: the provider's `request` accepts the name from the wallet host, as a separate
  argument and never from the connect params. Minor.
- `@appliedblockchain/giano-wallet-transport`: exports the shared name check. Minor.
- `services/wallet-web`: one line on the connect screen.
- Docs: `specs/INTEGRATION.md`, `specs/DEVELOPER-GUIDE.md`, `packages/connector/README.md`,
  `packages/wallet-kit/README.md`.
- No wallet-api, database, contract or dependency change.
