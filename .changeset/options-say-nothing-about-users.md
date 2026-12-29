---
"@appliedblockchain/giano-wallet-core": major
"@appliedblockchain/giano-wallet-kit": major
---

Sign-in no longer depends on wallet-api naming a user's passkeys.

From this release, wallet-api's `POST /v1/webauthn/options` tells a caller without the tenant's admin key nothing about an `externalUserId`: on a tenant with open registration, `userExists` is always `false`, `credentialIds` is always empty, `kind: "auto"` always gives a registration challenge, and a registration for an id that already has a user is refused by `registration/verify` (`409 already-registered`), no longer by `/options`. Before, anyone who could set an `Origin` header could list which external user ids hold a wallet, and their passkey credential ids. A caller with the admin key (a registration grant, closed registration) gets the same answer as before.

What changes in `createWalletApiInjection` (wallet-core):

- A connect with no choice and no session decides from what the device knows, where it used to ask wallet-api. When the answer names credentials (a registration grant, or an older wallet-api), they are offered as before. Otherwise a device known to hold a passkey signs in with whichever passkey it holds (a discoverable sign-in), and any other device creates a wallet. The injection knows a device holds a passkey from an initial `sessionToken`, from a sign-in or a registration made since it was created, and from the new option `deviceHoldsPasskey`. None of this is read when a `getRegistrationGrant` is configured.
- `connectChoice: "new"` registers under a fresh external user id when the device is known to hold a passkey (and no `getRegistrationGrant` is configured), without asking wallet-api whether the stored id is taken. It still does when wallet-api says so (`userExists`).
- New option `deviceHoldsPasskey?: () => boolean`: whether this device registered or signed in with a passkey before. Persist it yourself, for example when `onSessionChanged` gives a token.
- New option `freshUserIdForNewWallet?: boolean`: register every new wallet under a fresh random external user id. For wallets whose external user ids are random.
- When `registration/verify` answers `409 already-registered`, the injection asks the browser to drop the passkey it just created (WebAuthn Signal API, where the browser offers it) and remembers that the user exists, so the next connect signs in.
- With a device that holds a passkey and a wallet-api that lists no credential for the stored user, a connect with no choice now signs in with the passkey the device holds. It used to create a second wallet.

wallet-kit passes both options: `deviceHoldsPasskey` from the mark it already keeps (`hasPasskeyOnDevice`), and `freshUserIdForNewWallet: true`. A wallet built on wallet-kit needs no code change.

Migration:

- **Order, for tenants with open registration: upgrade the wallet first (wallet-web, or your wallet's wallet-kit and wallet-core), then wallet-api.** This is the reverse of the usual order. This release's wallet works against an older and a newer wallet-api. A wallet on 9.9.0 or older against the new wallet-api fails in two cases, each after creating a passkey that registration then refuses: "create a new account" on a device that already has one, and a connect with no choice by a returning user who has no session. Tenants with closed registration are not affected.
- If you call `createWalletApiInjection` yourself with no registration grant and connect with no `connectChoice`: pass `deviceHoldsPasskey`, or let the user choose and pass `connectChoice`. Without either, a returning user who signed out and reloaded is taken for a new one, and their registration is refused (`409 already-registered`, the error's `code` is `already-registered`) when the external user id is theirs. The next connect on the same injection signs in; after a reload it fails the same way, so catch that code and connect with `connectChoice: "existing"`. With a `getRegistrationGrant` nothing changes: wallet-api's answer decides, and `deviceHoldsPasskey` is not read.
- If you call `POST /v1/webauthn/options` yourself without the admin key: ask for `kind: "authentication"` to sign in (`auto` no longer resolves to it), expect no `credentialIds`, and handle `409 already-registered` from `registration/verify`.
- On an open-registration tenant, use external user ids that cannot be guessed: anyone can still register an id nobody uses, and a refused registration says the id is taken.
