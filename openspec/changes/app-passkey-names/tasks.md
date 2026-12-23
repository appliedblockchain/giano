# Tasks

All tasks go in one implementation PR.

## 1. Name rule and creation

- [ ] 1.1 wallet-transport: export one function that trims and checks a display name (D4), and use it for the invite label in
      `packages/wallet-kit/src/host.ts`. Verify with unit tests: 1, 120 and 121 characters, only spaces, a control character,
      U+202E, U+200B, U+2028, a non-string, and accents accepted. The existing invite tests pass unchanged.
- [ ] 1.2 wallet-kit: change `passkeyName` to `(brand, name?, _now?)`, with the deprecated third parameter kept (D6). Verify with
      unit tests: brand alone, brand and name, an invalid name, a wallet address as the second argument gives the brand
      alone, and a call with three arguments still compiles.
- [ ] 1.3 wallet-kit: stop passing `walletName` in `runtimes.ts`, and use the brand alone for an addition on this device and a
      claim in `management/controller.ts` (D6, D7). Verify with unit tests that no name contains an address and that the
      Signal API is not called.
- [ ] 1.4 wallet-core: pass the claimed label to the `userName` function in `create-passkey.ts`, and use it for an invite in
      `management/controller.ts` (D7). Verify with unit tests: a label, a null label, and an existing one-argument function.
- [ ] 1.5 wallet-core: accept `{ passkeyName }` as a second argument of the provider's `request` in `provider.ts` (D5). Verify
      with unit tests: the name is used, a missing, empty or non-string one falls back to `getNameForCredential()`, a
      `passkeyName` or `passkeyUserName` in the connect params is ignored, and two concurrent connects keep their own names.

## 2. App-provided name

- [ ] 2.1 connector: add `passkeyUserName` to `createGianoWalletProvider` (D3, D4). Verify with unit tests: a string, a function
      read at each connect, a function that throws, no option, and an invalid name left out with a warning that does not
      contain it. Verify also that the wagmi connector's `connect` sends it.
- [ ] 2.2 wallet-kit: add the `appPasskeyNames` host option and `connect.newPasskeyName`, and forward the name only when the
      screen showed it and the user chose to create (D2, D5). Verify with unit tests: option off, invalid name, each of the
      connect offers (the name is there exactly when an action creates a wallet), each decision, and an application's own `connectChoice` or `passkeyName` param still ignored.
- [ ] 2.3 wallet-web: enable the option, and show the name in `Connect.tsx`. Verify with E2E in `connect-choice.spec.ts`: the
      full name is on screen, the created passkey has that `userName`, and no name is shown when the screen
      offers no creation.
- [ ] 2.4 E2E: update the naming test in `multi-device.spec.ts` (brand alone for a claim) and assert the label in
      `member-invites.spec.ts`. Set the brand explicitly, because G64 changes the default. Assert also that no wallet-api
      request contains the app-provided name.

## 3. Documentation and release

- [ ] 3.1 Document `passkeyUserName` in `specs/INTEGRATION.md`, `specs/DEVELOPER-GUIDE.md` and `packages/connector/README.md`: the
      format, the rule, the fallback, and that an email becomes visible in the user's password manager. Verify that the
      examples type-check against the built package.
- [ ] 3.2 Document `appPasskeyNames` and `connect.newPasskeyName` for a bring-your-own wallet in `packages/wallet-kit/README.md`.
      In `specs/DEVELOPER-GUIDE.md` §5.5b, say that a wallet that calls the provider directly must build the name with
      `passkeyName` and show it before it sets the `passkeyName` argument (D5). Verify that the option, field and argument
      names match the exported types.
- [ ] 3.3 Add a changeset: minor for the connector, wallet-kit, wallet-core and wallet-transport. Verify that the changeset
      check passes.
- [ ] 3.4 Create a passkey in a real Chrome with an app-provided name. Verify that the password manager shows
      `<brand> · <name>`.

## Workflow follow-up

- The implementation PR archives this change and syncs `passkey-sign-in`, after checking it against G64 and G66 if either
  landed first.
