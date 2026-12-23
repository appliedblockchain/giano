# Proposal

## Why

The Portafino demo on 2026-12-23 showed that some Giano screens confuse non-technical users (ticket G64). The upgrade
must not feel worse than the version those users have today.

## What Changes

- **"Account" instead of "wallet" (R1).** All text the Stock Wallet shows, whether `services/wallet-web` or a Giano package writes it, calls the user's Giano
  account an "account": "Create a new account", "Manage your account". The other kind of owner, today an "Ethereum
  account", becomes an "external address", and its button reads "Add an external Ethereum address". Test ids, code
  identifiers, API names and package names do not change. Where "wallet" means the app or a service, the sentence is
  reworded and names neither. The header shows only the brand name. The default brand name, used when the tenant's
  settings cannot be loaded, changes from "Giano Wallet" to "Giano". A service error is shown in the Stock Wallet's own
  words, with the raw text only in the console.
- **A readable sign-in message (R2).** A valid Sign-In with Ethereum (EIP-4361) message that matches the requesting
  application, the connected account and the session's chain shows its statement as the main text. The full message is
  under "Show details". A message for another domain, address or chain shows a warning and the full message, and can
  still be signed. Every other message keeps the current screen, also one whose `URI` names another host.
- **A passkey name field that looks editable (R3).** The field on the screen shown after a passkey is created gets an
  edit icon and clearer input styling.

No breaking change. The order of the buttons on the connect screen does not change.

Not in this change:

- the passkey's name in the browser's list (G65);
- the text of the demo, the BYO example and the consoles, and errors that only an application receives;
- the tenant's brand name in the window title, a possible follow-up: the title is "Giano" for every tenant;
- the connect screen for new users and the account chooser (G66, which replaces R4 of G64).

## Capabilities

### New Capabilities

- `account-wording`: the words the Stock Wallet uses for the Smart Account and for an external address that owns it, how
  it avoids naming itself, and how it shows a service, setup or request error.
- `sign-in-message`: how the Stock Wallet shows a Sign-In with Ethereum message, and what it warns about.

### Modified Capabilities

- `passkey-sign-in`: the connect screen's labels say "account".
- `passkey-identification`: the signed-out view's label says "account", and the new passkey's name field is
  recognisable as editable.
- `wallet-transaction-review`: the warning says that a transaction or call "cannot be explained", without naming the
  wallet.
- `wallet-tenant-config`: the brand name used when the tenant's settings cannot be loaded is "Giano".

## Impact

- `services/wallet-web`: copy in all views, the text of service errors, the sign screen, the connect screen, the created
  step and styles.
- `@appliedblockchain/giano-wallet-kit`: the wording of the messages a wallet shows, which a BYO Wallet that displays
  them also gets; the default brand name, which a BYO Wallet that sets no name also gets; an optional error code next to
  the messages that have none; a strict EIP-4361 parser and check. Minor.
- E2E tests that find elements by a changed label, and documentation that quotes one.
- `GLOSSARY.md`: each PR updates the terms it changes or adds.
- Integration guides: `specs/DEVELOPER-GUIDE.md`, `packages/wallet-kit/README.md`.
- No wallet-api, contract, database or dependency change.
