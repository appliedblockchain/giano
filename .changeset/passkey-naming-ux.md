---
"@appliedblockchain/giano-wallet-core": minor
"@appliedblockchain/giano-wallet-kit": minor
---

Passkey naming (openspec passkey-naming-ux).

- wallet-kit: a wallet's first passkey is created under the tenant's brand name alone (`passkeyName(brand)` no longer appends the date; its `now` parameter is deprecated and ignored). Once the wallet address is known, the wallet asks the browser to rename it `<brand> · 0xABCD…1234` through the WebAuthn Signal API (`PublicKeyCredential.signalCurrentUserDetails`), where the browser offers it. Browsers without the API keep the brand name.
- wallet-core: new optional injection method `getNameForWallet(walletAddress)`. When it is set, the provider signals that name for a new passkey's own user handle after creating it. The call is best effort and never fails or delays the connect. `createWalletApiInjection` gains `walletName` (supplies that method) and `onCredentialRegistered({ credentialId, walletAddress })`. A `signalPasskeyName` helper is exported.
- wallet-kit: new `createWalletHost` option `nameNewPasskeys` (also a `WalletHostProvider` prop), off by default. When it is on, a connect that creates a wallet shows a consent of kind `created` (`PasskeyCreatedNotice`: wallet address, credential id, registry row, `rename(name)`) before the application hears back. Approving or rejecting it just closes it; it has no alternative and never opens the management view while the connect waits. `WalletRuntimes.takeRegistration` reports the passkey a connect registered; connects run one at a time through their `created` step, so a second connect cannot take the first one's passkey. `createHostNewPasskeys(walletApiUrl, credentialReadTimeoutMs?)` shows the step without storage details when the registry read takes longer than 5 seconds. A wallet UI that does not enable the option connects as before.
- wallet-kit: on a device with no session and no passkey mark, approving a connect now creates a new wallet (connect choice `new`). It used to sign in with the stored user's passkeys when that user had some, which did not match the "Create a new wallet" label.
