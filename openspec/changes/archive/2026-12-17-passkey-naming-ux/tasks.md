# Tasks

## 1. Passkey name (D1)

- [x] 1.1 wallet-kit: `passkeyName(brand)` returns the brand alone when no wallet address is given; update its
      tests and the `runtimes.ts` comment.
- [x] 1.2 wallet-core: add optional `getNameForWallet(address)` to `GianoProviderInjection` (and the validating
      wrapper's type guard), and a `signalPasskeyName({ rpId, userId, name })` helper that feature-detects
      `PublicKeyCredential.signalCurrentUserDetails` and swallows errors.
- [x] 1.3 wallet-core provider: after creating a credential and adopting its account, call the helper with the
      credential's user handle, `window.location.hostname` (ox's default relying party) and `getNameForWallet(address)`, without awaiting it in the
      connect. Unit tests: called with the right handle and name, absent API is a no-op, a rejection does not fail
      the connect, no call without `getNameForWallet`.
- [x] 1.4 wallet-kit runtimes: pass `getNameForWallet: (a) => passkeyName(brand, a)` to the wallet-api injection.

## 2. Created step (D2, D3)

- [x] 2.1 wallet-core: `createWalletApiInjection` option `onCredentialRegistered({ credentialId, walletAddress })`,
      called after a successful registration; test.
- [x] 2.2 wallet-kit: record the last registration per connect; consent kind `created` with `{ credentialId,
      walletAddress, credential | null }` requested after a connect that registered, when
      `createWalletHost({ nameNewPasskeys: true })`; `WalletHostProvider` passes the option. Tests: shown only when
      enabled and only after a registration; accounts returned after approve or reject; the registry read failing
      still shows the step.
- [x] 2.3 wallet-web: `PasskeyCreated` view (name field prefilled from provider and device, Save / Skip, sync status
      or not-synced warning pointing to Manage for a backup, with no action that opens Manage during the connect); wire it
      in `App.tsx`; enable
      `nameNewPasskeys`. Show and console-log save success or failure.
- [x] 2.4 E2E (demo suite): a new wallet from connect shows the step, the saved name appears in Manage, and the
      dApp gets the address.

## 3. Connect screen (D4)

- [x] 3.1 wallet-web `Connect.tsx`: outcome labels and one-line explanations per state, primary emphasis, neutral
      Cancel, signing in emphasised without a session; mark the approve button with `data-approve`. Update styles.
- [x] 3.2 Update E2E expectations that read the old button texts, if any.

## 4. Release

- [x] 4.1 Changeset: wallet-core and wallet-kit minor (wallet-web is on the changeset ignore list).
- [x] 4.2 Local CI (`node scripts/ci-local.mjs`), then open the draft PR. (Local CI skipped by the developer; GitHub CI
      covers it.)
