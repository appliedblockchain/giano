# Design

## Context

- `passkeyName(brand, walletAddress?)` (`packages/wallet-kit/src/passkey-on-device.ts`) names a passkey for the
  authenticator's list: `<brand> · 0xABCD…1234` when the wallet is known (a passkey added to an existing wallet),
  else `<brand> · YYYY-MM-DD`. A first passkey's wallet is derived from the passkey's own key, so its address cannot
  be known when `navigator.credentials.create` runs.
- The provider (`packages/wallet-core/src/provider.ts`) creates the credential with a fresh random user handle per
  credential and the relying party `location.hostname` (ox's default), then calls `injection.onCredentialCreated`,
  which for wallet-api registers the passkey and receives `{ walletAddress, credentialId, session }`.
- The registry already holds the passkey's provider (from the AAGUID), its backup state and the device and browser it
  was added from (`GET /v1/me/credentials`), and a rename endpoint (`PATCH /v1/me/credentials/:id`).
- The connect consent (`services/wallet-web/src/views/Connect.tsx`) has three states (`session`, `held-passkey`,
  `default`), each with a primary action and an alternative. The popup closes as soon as the application hears back,
  so anything shown after a connect must be shown before the host returns the result.

## Decisions

### D1. Brand-only name at creation, address name through the Signal API

A first passkey is created with `user.name = user.displayName = <brand>`. After the provider has the wallet address
(registration returned it, or the account was derived), and when the injection implements the new optional
`getNameForWallet(address)`, the provider calls
`PublicKeyCredential.signalCurrentUserDetails({ rpId, userId, name, displayName })` with the credential's own user
handle (base64url) and the same relying party as the creation. The call is feature-detected, not awaited by the
connect, and its errors are swallowed and logged at debug level.

Because each credential has its own user handle, the signal renames that passkey only.

Alternatives considered: keep the date (rejected by the tech lead); name it after the wallet before creation (not
possible, the address derives from the key); a random word or counter (says nothing the user can use).

### D2. The "created" step is a consent kind, opt-in on the host

`createWalletApiInjection` gains `onCredentialRegistered({ credentialId, walletAddress })`, called after a successful
registration. wallet-kit's runtimes record the last registration. After an `eth_requestAccounts` that created a
passkey, and before returning the accounts, the host requests a consent of kind `created` carrying the credential
id, the wallet address, and the registry row when `GET /v1/me/credentials` can read it. The step is shown only when
`createWalletHost({ nameNewPasskeys: true })`; the default keeps today's behaviour, so a bring-your-own wallet that
does not render the kind is not stuck on it. A failed registry read still shows the step, without storage details.

Saving the name calls the existing rename. A failed save is shown and logged and does not fail the connect. Skipping
leaves the passkey unnamed, as today. If the user closes the window during the step, the application gets the usual
"popup closed" error; the wallet and session exist, so the next connect continues with the session. Telling the
application the result before the step (a pending-result transport event) would change the wire format and the
published connector, so it is left out.

### D3. Backup warning from the authenticator's own report

The step shows "Synced" with the provider when `storage.synced` is true, and a warning with an "Add a backup" action
when it is false. "Add a backup" opens Manage in the same popup, before the connect returns, where the user adds a passkey. With `synced`
null (not reported), no claim is made. The storage stays display only (passkey-storage spec).

### D4. Connect copy names outcomes; behaviour unchanged

| State | Primary | Alternative |
|---|---|---|
| `session` | Continue with this wallet's passkey | Use another passkey |
| `held-passkey` | Sign in with my passkey | Create a new wallet |
| `default` | Create a new wallet | Sign in with my passkey |

In the `default` state the device has never signed in here, so its primary action creates a wallet. One edge case
remains: a stored user that has credentials but no "passkey on this device" mark. The primary then asks the browser
for that user's passkeys, as it does today. The browser's own dialog says it is a sign-in, and nothing is created.

Each button gets a one-line explanation. The primary action and the alternative keep their decisions and `data-testid`s.
Cancel becomes a neutral text button. A note under the actions (not in the `session` state) says: "Passkey on your
phone? Choose the phone option in the next window and scan the QR code. A new wallet takes two scans: one to create
it, one to sign in."

## Risks / Trade-offs

- Signal API support varies (Chrome 132+ on desktop and Android; other browsers vary or ignore it). Where it is
  unsupported the list shows the brand alone, which is still better than the date, but two first passkeys of one
  tenant on such a browser look the same. The user can still tell them apart in the wallet by their label (D2).
- The created step delays the application's connect result until the user presses Done or Skip, within the
  transport's 5-minute request timeout.
- A misreported backup state only mislabels the warning (display only).
