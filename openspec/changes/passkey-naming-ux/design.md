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

The step shows "Synced" with the provider when `storage.synced` is true, and a warning when it is false that tells the
user to add a backup passkey from Manage once connected. With `synced` null (not reported), no claim is made. The
storage stays display only (passkey-storage spec).

The step offers no action that opens Manage. It runs while the application's `eth_requestAccounts` is still waiting,
with the connector's default request timeout (300 s); adding a device in Manage can take as long as its pairing code
lasts, so the application would get a timeout, or "popup closed", for a connect that went through. Letting the
connect wait without a timeout, or telling the application the result first, would change the published connector or
the transport, which this change leaves alone (see D2).

### D4. Connect copy names outcomes; behaviour unchanged

| State | Emphasised | Secondary |
|---|---|---|
| `session` | Continue with this wallet (approve) | Use another passkey (alternative) |
| `held-passkey` | Sign in with my passkey (approve) | Create a new wallet (alternative) |
| `default` | Sign in with my passkey (alternative) | Create a new wallet (approve) |

Without a session, signing in always leads: a returning user on a new device should not be pushed into a second
wallet. In the `default` state that means wallet-web shows the alternative decision first and emphasised; the
decisions themselves are unchanged. The button wired to `approve` carries `data-approve`, which the E2E helpers use, and
each button keeps a test id named by its outcome (`connect-primary` for the approve action in `session` and
`held-passkey`, `connect-new-wallet` for creating, `connect-existing-passkey` and `connect-other-passkey`).

Each button gets a one-line explanation. Cancel becomes a neutral text button. The text above the buttons says the
browser lets the user sign in with a passkey from any device or app that stores it (this device, a password manager or
a phone); the wallet cannot know where the passkey is. An earlier draft added a note about phone QR scans under the
buttons; it was dropped as noise.

