## Why

An application's sign-out leaves the user signed in to Giano. `account-selection-on-connect` (G66) guides the next person to
the right account, but on a shared browser the previous user's Giano session stays open until it expires. The only way for an
application to end it is the tenant admin key, which signs the user out of every device. Ticket G69.

## What Changes

- The connector has `provider.signOut()`. It disconnects the application and ends the Giano session on this browser, with no
  popup and no user gesture, and says whether the end was confirmed.
- On a connect, the wallet gives the connected application a sign-out handle: a value that can end that one session and do
  nothing else.
- wallet-api issues the handle to the session, and has a public endpoint, after RFC 7009, that ends the handle's session.
- `disconnect()` and `wallet_revokePermissions` keep the Giano session, as before.
- The reference dApp has a Sign-in tab: a pretend application login beside the Giano session, to try what happens when users
  sign in, sign out and change on one browser. It can run on the workspace's connector, to try a change before its release.

## Capabilities

### New Capabilities

- `app-sign-out`: how an application ends the wallet session on its own sign-out.

### Modified Capabilities

- `demo-dapp`: the Sign-in section, and a development-only way to run on the workspace's connector.

## Impact

- `services/wallet-api`: migration `0020`, one nullable column on `sessions`; two routes.
- `packages/wallet-core`: `getSignOutHandle()`. `packages/wallet-kit`: `giano_getSignOutHandle`. `packages/connector`:
  `signOut()`.
- `services/custom-example`: the Sign-in tab, and connector 9.8.0, the first with `loginHint` and `prompt`.
- wallet-api and the wallet are deployed before applications use the new connector.
