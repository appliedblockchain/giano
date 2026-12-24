## Why

The wallet keeps its own session, so the person who connects may not be the person signed in. In a client test, a new
user signed up in a browser where another user's session was open. The connect screen did not say whose account it was
and offered no way to create one, so the new user could only continue with the other user's account or fail. An
application has the information that would help, such as the address it has on record or that the user is new, and no way
to pass it on. Ticket G66.

## What Changes

- The connect screen says which account is signed in, by its passkey's name and shortened address, and always offers
  "Use another passkey" and "Create a new account", also with a session.
- A connect accepts two optional values, after OpenID Connect: `loginHint`, the wallet address the application expects,
  and `prompt`, `create` or `select_account`. The connector takes both as options, or with one request.
- They change the order, the emphasis and the messages of the connect screen, never its actions. An invalid value is
  ignored.
- When the account a connect gives is not the expected one, the wallet says so before it answers the application, and
  offers to try again.
- Choosing to create an account creates one, whoever is signed in. Before, the session won.
- wallet-kit has this behind a host option, `accountSelection`, off by default. The stock wallet enables it.

## Capabilities

### Modified Capabilities

- `passkey-sign-in`: a session no longer decides over the user's choice to create an account, the connect screen names the
  account signed in and offers creation, and an application can guide the choice.

## Impact

- `packages/wallet-transport`: the checks of both values. `packages/wallet-core`: `connectChoice: "new"` with a session.
  `packages/wallet-kit`: the host option, `connect.selection`, `approveNewAccount`, the `account-mismatch` request.
  `packages/connector`: the two options.
- `services/wallet-web`: the connect screen and the new mismatch screen.
- `e2e`: the dApp fixture and `connect-choice.spec.ts`.
- No change to wallet-api, the contracts or stored data. An application that sends nothing keeps working, and its users see
  the account's name and one more action.
