## 1. wallet-api

- [x] 1.1 Add migration `0020`, the handle and both routes. Verify with `session-lifecycle.test.ts` and `migrations.test.ts`
- [x] 1.2 Regenerate the OpenAPI document. Verify with `openapi:check`

## 2. Wallet and connector

- [x] 2.1 Add `getSignOutHandle()` to the injection. Verify with `provider-injection.test.ts`
- [x] 2.2 Answer `giano_getSignOutHandle` for a connected application. Verify with `host-sign-out.test.ts`
- [x] 2.3 Add `signOut()`. Verify with `create-giano-wallet-provider.test.ts`

## 3. Demo

- [x] 3.1 Add the Sign-in tab. Verify with `app-users.test.ts` and `demo/app-sign-in.spec.ts`
- [x] 3.2 Add `pnpm demo:workspace`, and sign out with it in a browser

## 4. End to end, docs and release

- [x] 4.1 Add `app-sign-out.spec.ts` and run it
- [x] 4.2 Update the integration guide, the developer guide, the SDK spec and the READMEs
- [x] 4.3 Add a changeset
