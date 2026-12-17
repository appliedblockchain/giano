# Proposal

## Why

Integrators and users cannot tell Giano passkeys apart. A tenant's first passkeys all show in the browser's and the
password manager's list as `<brand> · YYYY-MM-DD`, so two passkeys made on the same day look the same, and the
integrator thinks it cannot change the name (Portafino feedback, 2026-12-16). The passkey UX research of 2026-12-14
and the connect pop-up proposal found three more gaps on the connect path:

- A new passkey has no label of the user's choosing until they open Manage and rename it.
- Nothing tells the user that a passkey saved to a Chrome profile or a single device does not sync.
- The connect screen's buttons do not say what they do: "Continue with passkey" creates a wallet on a device that
  never signed in, and "Use a passkey I already have" reads as the same action. Nothing warns that a passkey on a
  phone means a QR scan.

The tech lead's decisions (Slack, 2026-12-16): the passkey name stays a tenant setting, taken from `branding.name`,
without the date suffix, with the wallet address suffix kept; users can set the passkey's description as soon as the
passkey is created. Applications do not set the passkey name in this change: a compromised front end could give a
user's passkey a misleading name.

## What Changes

- **Passkey name.** A wallet's first passkey is created with the tenant's brand name alone, not `<brand> · <date>`.
  Once its wallet address is known, the wallet asks the browser, through the WebAuthn Signal API
  (`PublicKeyCredential.signalCurrentUserDetails`), to rename it `<brand> · 0xABCD…1234`, the name passkeys added
  to an existing wallet already get. Browsers without the Signal API keep the brand name. The rename is best effort and
  never fails a connect.
- **Name the passkey and check its backup right after creation.** When a connect creates a new wallet, the stock
  wallet shows a "Your wallet is ready" step before the application hears back. The step has a name field
  prefilled with where the passkey is stored and the device it was made on. Saving it uses the existing rename
  (`PATCH /v1/me/credentials/:id`). When the authenticator reports that the passkey is not backed up, the step warns that it
  exists only on this device or browser and offers to add a backup passkey through Manage. The step is opt-in on
  `createWalletHost`, so a bring-your-own wallet that does not render it is unchanged.
- **Connect screen.** Buttons named by outcome ("Sign in with my passkey", "Create a new wallet", "Use another
  passkey"), one primary action, Cancel as a neutral button, a one-line note that a passkey on a phone means scanning a
  QR code (and that a new wallet takes two scans), and plain wording about where the passkey lives. Behaviour and test
  ids are unchanged.

Not in this change: a Giano-drawn passkey picker before sign-in (without a session Giano cannot list a wallet's passkeys
without disclosing them), an application-set passkey name, provider guidance before the OS dialog, and a single-scan
creation flow.

## Impact

- `@appliedblockchain/giano-wallet-core`: the injection may name a passkey after its wallet once known (new optional
  `getNameForWallet`), and the provider signals the new name after creating a credential. `createWalletApiInjection`
  gains an `onCredentialRegistered` callback. Minor, additive.
- `@appliedblockchain/giano-wallet-kit`: `passkeyName` drops the date; new consent kind `created` behind a new
  `createWalletHost` option `nameNewPasskeys`; `WalletHostProvider` passes it through. Minor, additive. A
  bring-your-own wallet sees a different first-passkey name in the browser list.
- `services/wallet-web`: the connect screen copy and layout, and the new "Your wallet is ready" view.
- No wallet-api, contract, database or wire-format change.
