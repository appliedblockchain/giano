# Tasks

## 1. Account wording and passkey name field (PR 2: R1, R3)

- [ ] 1.1 wallet-web: replace "wallet" with "account" in the user-facing text of `index.html`, `App.tsx`, `main.tsx` and
      every file under `src/views`, keeping test ids and identifiers (D1). Verify with a case-insensitive search for
      "wallet" in `services/wallet-web`: only identifiers, test ids, comments and third-party names remain.
- [ ] 1.2 wallet-web: use "external address" for address owners in `Manage.tsx` (list title and repair notes),
      `AddressFlow.tsx`, `RemoveFlow.tsx` and `RepairFlow.tsx`, and "Add an external Ethereum address" for the action
      (D1). Verify that a search for "Ethereum account" in `services/wallet-web` finds nothing.
- [ ] 1.3 E2E: update the tests that select or check changed text (`wallet-management`, `multi-device`,
      `demo/passkey-device-preference`), and assert the new connect and Manage labels. Verify that these suites pass.
- [ ] 1.4 Documentation: update the places that quote a changed label, including `specs/WALLET-SDK-SPECS.md`. Verify with
      a search for each old label outside changelogs and archived changes.
- [ ] 1.5 Glossary: update `GLOSSARY.md` (Smart Account, Owner, Wallet Management, new External Address) and the
      "Externally-owned account" entry in `specs/WALLET-MANAGEMENT-REQUIREMENTS.md` (D1). Verify that each entry matches
      the labels on screen.
- [ ] 1.6 wallet-web: add the edit icon button and the clearer input styling to `PasskeyCreated.tsx` and `styles.css`
      (D5). Verify in `e2e/tests/demo/passkey-created.spec.ts`: the icon is visible with a prefilled name, and using it
      focuses the field.
- [ ] 1.7 wallet-kit, and any other package whose messages `wallet-web` shows: use the same terms in those messages,
      keeping codes, reasons and developer-only errors (D1). Find them from each place `wallet-web` renders a message.
      Verify that the packages' unit tests pass with the new text and that no message shown on screen says "wallet".
- [ ] 1.8 Add a changeset for the packages changed in 1.7: patch, with a note for BYO Wallets. Verify that the changeset
      check passes.

## 2. Readable sign-in message (PR 3: R2)

- [ ] 2.1 wallet-kit: add the strict EIP-4361 parser next to `personal-message.ts` (D2). Verify with unit tests: valid
      messages with and without a statement and optional fields; a message with the same fields as Portafino's (statement,
      long hexadecimal nonce, `Expiration Time`, `Request ID`) and made-up values; and refusals for extra text before or after, missing,
      repeated or reordered fields, a wrong version, a malformed address or timestamp, CRLF line endings and a
      `urn:recap:` resource.
- [ ] 2.2 wallet-kit: add the comparison with the origin, the connected account and the chain, and export the function and
      its result type (D3). Verify with unit tests: letter case, default port, subdomain, other port, other scheme,
      international name, user information in the domain, other address, other chain, several differences, unknown
      account, and no warning for an expired message.
- [ ] 2.3 wallet-web: render the three results in `SignMessage.tsx`, with "Show details" and one warning per mismatch, and
      all warnings outside the details (D4). Verify with E2E: a matching message shows the statement with the details
      collapsed; a message for another domain shows the warning and the full message and can be signed; a plain message
      is unchanged.
- [ ] 2.4 Document the sign-in view and its conditions in `specs/DEVELOPER-GUIDE.md`, and the new export in
      `packages/wallet-kit/README.md`. Verify that the documented example message passes the parser's tests.
- [ ] 2.5 Glossary: add Sign-In Message to `GLOSSARY.md` (D1). Verify that it matches the `sign-in-message` spec.
- [ ] 2.6 Add a changeset: wallet-kit minor. Verify that the changeset check passes.

## Workflow follow-up

- PR 3 archives this change and syncs its specs, after checking them against G66 if that landed first.
