# Design

## Context

See proposal.md for the motivation. The facts below come from reading the code.

- **Signing.** `services/wallet-web/src/views/SignMessage.tsx` shows `personal_sign` and `eth_sign` messages with
  `describePersonalMessage`, which returns text only for valid UTF-8 with no hidden character, and hex otherwise. It has
  no EIP-4361 handling. The chain warning exists for typed data only.
- **Tests.** `wallet-web` has no unit tests: E2E covers its screens. `wallet-kit` has unit tests.

## Goals / Non-Goals

**Goals:**

- Put every decision that can be tested without a browser in `wallet-kit`, and keep `wallet-web` to display.
- Keep the behaviour of a BYO Wallet as it is. Only the wording of the `wallet-kit` messages it displays changes.

**Non-Goals:**

- Verify a sign-in message on behalf of the application's server: nonce, times and signature stay its job.
- Change which actions the connect screen offers, or their order: that is G66.
- Rename anything in code, in an API or in a test id.
- Change the text of the demo, the BYO example or the consoles, or errors that only an application receives.

## Decisions

### D1. Two terms, one for each meaning

| Meaning | Term |
|---|---|
| The user's Smart Account | account |
| An owner that is an Ethereum address | external address |
| The action that adds one | Add an external Ethereum address |

"Address" alone is not enough for the owner, because Manage also shows the Smart Account's own "Address". This applies
to `Manage.tsx` (the list, the signed-out introduction, the last-owner note and the repair notes), `AddressFlow.tsx`,
`RemoveFlow.tsx` and `RepairFlow.tsx`, and to the grant notice in `wallet-kit`'s management controller. Many of these
strings say only "account", not "Ethereum account", so a search for the old term does not find them. Titles and buttons in
the add flow follow: "Review: add this external address", "Add address", "External address added". Text that means someone else's wallet
("a software or hardware wallet you already hold") is reworded too, for example "an Ethereum address you control in
another app or hardware device".

"Account" has no third meaning. `AddFlow.tsx` and `InviteFlow.tsx` say "saving it to your account failed" for the user's
record in wallet-api. They drop those words: "but saving it failed".

Some texts send the user to the management screen by quoting "Manage wallet" (`PasskeyCreated.tsx`, `ConnectRefused.tsx`,
`manage/shared.tsx`, `ClaimFlow.tsx`). That is the label of a button in the demo, and each application chooses its own.
These texts describe the action and quote no label, for example "To use it here, manage your account on a device whose
passkey already works on this network". The demo's button does not change.

The messages that Giano packages write and the Stock Wallet shows follow the same terms. Most come from `wallet-kit`: the
management controller, the repair notes and the refusal notice. Rewording them in the package was chosen over
translating them in `wallet-web`, which would need a copy of each message and would miss new ones. The error codes and
reasons that code reads do not change. A message that reaches both the screen and an application gets the new wording.

The page title in `index.html` becomes "Giano".

Existing test ids stay, such as `connect-new-wallet` and `manage-create-wallet`. E2E tests that select the owner row by
the text "Ethereum account", or check "already controls this wallet", change with the copy. The BYO example has its own
copy and does not change.

Documentation changes only where it quotes a changed label. That includes the sample code in
`specs/WALLET-SDK-SPECS.md`.

`GLOSSARY.md` keeps "Smart Account" as the term for documentation, code comments and specs, and keeps "Account" in its
list of terms to avoid there. The entry gains the exception: user-facing text in the Stock Wallet says "account". Each PR
updates the glossary for what it ships, so that the glossary never describes something that does not exist yet:

| PR | Glossary change |
|---|---|
| 2 | Smart Account: the user-facing word. New entry External Address, linked from Owner. Wallet Management: its user-facing name, "Manage your account" |
| 3 | New entry Sign-In Message: an EIP-4361 message, and when the Consent Screen shows its statement |

The glossary in `specs/WALLET-MANAGEMENT-REQUIREMENTS.md` has "Externally-owned account". It gets the user-facing term too.

### D2. A strict EIP-4361 parser in wallet-kit

A new module next to `personal-message.ts` parses the text that `describePersonalMessage` returns and compares it with
the request. It is a pure function of the message, the application's origin, the connected address and the session's
chain, and returns one of three results:

| Result | Screen |
|---|---|
| Not an eligible sign-in message | The current screen |
| A match, with the main text | The main text, and the full message under "Show details" |
| Mismatches, a list of differences | One warning for each, and the full message |

The parser reads the whole message, line by line, in the order the standard gives, and fails on anything left over. The
layout, field names, field order, version `1`, address, chain id, nonce and timestamps must be valid. The statement is
one line. It may contain any visible character, although the standard allows only ASCII, because statements in Italian
and other languages use accents. Most hidden characters never reach the parser, because such a message is already hex.
Blank characters do reach it, because `HIDDEN_CHARACTER` does not cover them. So the statement must have at least one
visible character, and the ASCII space is the only blank it may contain. A tab, a line or paragraph separator (U+2028,
U+2029), any other Unicode space (such as U+00A0 or U+3000) or the blank Braille pattern (U+2800) makes the message not
eligible. Otherwise a site could show an empty main text and leave the real content collapsed.

Alternative considered: viem's `parseSiweMessage`. It is lenient: it accepts extra text, which the collapsed view would
then hide from the user. Unit tests may use viem's `createSiweMessage` to produce valid input.

A message with a `urn:recap:` resource (EIP-5573) grants capabilities, so it is not eligible: a collapsed view would
hide what is granted. The check ignores letter case, because the scheme and the namespace of a URN do. Other resources
are allowed and stay in the details.

### D3. Comparison rules

- **Domain.** The domain may hold only a host and an optional port. User information, a path, a query or a fragment
  makes the message not eligible. The domain is read as a URL with the origin's scheme, so the URL parser normalises
  letter case, the default port and international names. The host and port must then equal the origin's. A scheme in the
  message must equal the origin's.
- **Address.** Compared with the connected account, ignoring letter case.
- **Chain.** Compared with the session's chain.
- **Unknown account.** If the connected account is not known when the screen opens, the current screen is used.
- **Expiry.** Not compared. The server refuses an expired message, and a wrong device clock would cause false warnings.

The default main text shows the origin's normalised host, not the text of the message. The origin banner stays above in
every case. A mismatch is a warning, not a refusal, as for typed data on another chain.

### D4. The full message uses the existing collapsed style

The details use the native `details` element with the style the transaction screen already has. The full message keeps
the test id `sign-payload`, wherever it is shown. All warnings are rendered outside the details.

### D5. The edit icon is a button that focuses the field

The icon is a small inline SVG button inside the field's right edge, with an accessible name. It moves the focus to the
input. The input keeps its test id, prefill and save behaviour. The border gets more contrast, and hover and focus have
a visible state. No icon package is added.

An alternative was plain text that becomes an input after a click. It adds a step, and the field would be harder to
notice.

## Risks / Trade-offs

- **[The statement is the application's own text and may mislead]** → It is the main text only when the domain matches
  the origin. The origin banner stays visible, and the full message is one click away.
- **[A malformed sign-in message gets no domain warning]** A hostile site can add text to another site's message so that
  the strict parser refuses it, while a lenient server might still accept it. → The user sees the full message with the
  origin banner, exactly as today. The change does not make this case worse, and does not improve it.
- **[Another Portafino message may differ]** A real message from its `/register` page on the dev site follows EIP-4361:
  it has a statement, `Expiration Time` and `Request ID`, and its domain and chain match. Messages from its other pages
  and addresses were not checked. → A message in another format keeps the current screen, and one with another domain
  shows a warning. Neither blocks signing.
- **[A BYO Wallet shows new wording]** A BYO Wallet that displays `wallet-kit` messages gets "account" where it had
  "wallet". → The changeset says so. Codes and reasons stay, so no logic breaks unless it compares message text.

## Migration Plan

Three stacked PRs, merged from the bottom: this proposal; R1 and R3; R2. The last one archives the change. Each PR can
be reverted alone, from the top. There is no data to migrate.

G66 changes the same connect screen and the same `passkey-sign-in` requirements. Whichever change lands second updates
its delta spec to the text the first one left.

## Open Questions

None.
