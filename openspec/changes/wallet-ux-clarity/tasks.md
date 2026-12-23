# Tasks

## 1. Account wording and passkey name field (PR 2: R1, R3)

- [x] 1.1 wallet-web: list each user-facing "wallet" in `index.html`, `App.tsx`, `main.tsx` and every file under
      `src/views`, and classify it: the user's account, the app or a service, or someone else's wallet. Then write
      "account", a sentence that needs no name, or a description, and remove "· secure wallet" from the header. Keep test
      ids and identifiers (D1). Verify with a case-insensitive search for "wallet" in `services/wallet-web`: only
      identifiers, test ids, comments and third-party names remain. Verify also that no sentence calls the app or a
      service "account", "Giano" or "this app".
- [x] 1.2 wallet-web: use "external address" for address owners in `Manage.tsx` (list title, signed-out introduction,
      last-owner note and repair notes), `AddressFlow.tsx` (titles, buttons, input errors and the review text),
      `RemoveFlow.tsx` and `RepairFlow.tsx`, and "Add an external Ethereum address" for the action. In `AddFlow.tsx` and
      `InviteFlow.tsx`, remove "to your account" from the text for a passkey that could not be saved (D1). Before the
      replacement in 1.1, list every user-facing "account" in `services/wallet-web`, because afterwards the two meanings
      look the same. Verify that each one on the list was changed, and that a search for "Ethereum account" finds
      nothing.
- [x] 1.3 wallet-web: in `PasskeyCreated.tsx`, `ConnectRefused.tsx`, `manage/shared.tsx` and `ClaimFlow.tsx`, describe how
      to reach the management screen and quote no button label (D1). Verify that a search for "Manage wallet" and "Manage
      account" in `services/wallet-web` finds nothing on screen.
- [x] 1.4 E2E: update the tests that select or check changed text (`wallet-management`, `multi-device`,
      `member-invites`, `transaction-display`, `batch-calls`, `demo/passkey-device-preference`), and assert the new
      connect and Manage labels. Verify that these suites pass.
- [x] 1.5 Documentation: update the places that quote a changed label, including `specs/WALLET-SDK-SPECS.md`,
      and the default brand name "Giano Wallet" there and in `specs/DEVELOPER-GUIDE.md`. Verify with a search for each
      old label outside changelogs and archived changes.
- [x] 1.6 Glossary: update `GLOSSARY.md` (Smart Account, Owner, Wallet Management, new External Address) and the
      "Externally-owned account" entry in `specs/WALLET-MANAGEMENT-REQUIREMENTS.md` (D1). Verify that each entry matches
      the labels on screen.
- [x] 1.7 wallet-web: add the edit icon button and the clearer input styling to `PasskeyCreated.tsx` and `styles.css`
      (D5). Verify in `e2e/tests/demo/passkey-created.spec.ts`: the icon is visible with a prefilled name, and using it
      focuses the field.
- [x] 1.8 wallet-kit, and any other package whose messages `wallet-web` shows: use the same terms in those messages,
      keeping codes, reasons and developer-only errors (D1). That includes the grant notice in the management controller,
      where "this account" means the external address. Classify each "wallet" as in 1.1.
      Find the messages from each place `wallet-web` renders one. Verify that the packages' unit tests pass with the new
      text, that no message shown on screen says "wallet" or names the app, and that each "account" in one means the
      Smart Account.
- [x] 1.9 wallet-kit: change the default brand name to "Giano" (D1). Verify with the config unit tests: the default is
      "Giano", and a tenant's own name is unchanged.
- [x] 1.10 wallet-kit: add the optional error code next to the messages that have none (D6). Verify with unit tests: a
      wallet-api error, a network failure and a cancelled passkey prompt carry a code, a message the kit wrote carries
      none, and existing codes are unchanged.
- [x] 1.11 wallet-web: show the Stock Wallet's own text by code in Manage and its flows, including each network's progress
      and the sponsorship refusal, and send the raw text only to the console (D6). Verify with E2E: a 500 from wallet-api
      while adding a passkey shows the general text, and a removed passkey's sign-in shows its own text. The
      existing tests for "could not be checked" and "no longer an owner" still pass unchanged.
- [x] 1.12 Add a changeset: wallet-kit minor, and patch for any other package changed in 1.8. It tells BYO Wallets about
      the new wording, the optional error code and the default brand name "Giano", which also names new passkeys created
      with it. Verify that the changeset check passes.
- [x] 1.13 wallet-web: show the general setup text in `main.tsx` when the configuration cannot be loaded, and remove the
      raw error from the malformed request card in `ReviewTransaction.tsx`; both raw texts go to the console (D6). Verify
      by reading that neither file renders an error's message, and with the type check.

## 2. Readable sign-in message (PR 3: R2)

- [x] 2.1 wallet-kit: add the strict EIP-4361 parser next to `personal-message.ts` (D2). Verify with unit tests: valid
      messages with and without a statement and optional fields; a message with the same fields as Portafino's (statement,
      long hexadecimal nonce, `Expiration Time`, `Request ID`) and made-up values; and refusals for extra text before or after, missing,
      repeated or reordered fields, a wrong version, a malformed address or timestamp, CRLF line endings, a `urn:recap:`
      and a `URN:RECAP:` resource, a statement of only spaces or only U+2800, and a statement that contains a tab, U+2028,
      U+2029, U+00A0 or U+3000. A statement with accents and ASCII spaces is accepted, both in a message that
      matches and in one for another domain.
- [x] 2.2 wallet-kit: add the comparison with the origin, the connected account and the chain, and export the function and
      its result type (D3). Verify with unit tests: letter case, default port, subdomain, other port, other scheme,
      international name, user information in the domain, other address, other chain, several differences, unknown
      account, and no warning for an expired message. For the `URI`: the same host with a path, another port and another
      letter case match; another host, the application's host only in the user information, and a URI with no host are not
      eligible; and a message with another domain and another `URI` host still gives the domain difference.
- [ ] 2.3 wallet-web: render the three results in `SignMessage.tsx`, with "Show details" and one warning per mismatch, and
      all warnings outside the details (D4). Verify with E2E: a matching message shows the statement with the details
      collapsed; a message for another domain shows the warning and the full message and can be signed; a message
      whose `URI` names another host shows the full message with no warning; a plain message is unchanged.
- [x] 2.4 Document the sign-in view and its conditions in `specs/DEVELOPER-GUIDE.md`, and the new export in
      `packages/wallet-kit/README.md`. Verify that the documented example message passes the parser's tests.
- [x] 2.5 Glossary: add Sign-In Message to `GLOSSARY.md` (D1). Verify that it matches the `sign-in-message` spec.
- [x] 2.6 Add a changeset: wallet-kit minor. Verify that the changeset check passes.

## Workflow follow-up

- PR 3 archives this change and syncs its specs, after checking them against G66 if that landed first.
