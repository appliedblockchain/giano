# @appliedblockchain/giano-wallet-kit

The framework-agnostic library that every Giano Wallet Origin app is built
from. It provides per-chain runtimes, the transport host with its consent gate, the
wallet-management controller, and React bindings at `@appliedblockchain/giano-wallet-kit/react`.
The Stock Wallet (`services/wallet-web`) is built on it; a BYO Wallet brings its
own UI on top. dApps never install it; they use
[`@appliedblockchain/giano-connector`](https://github.com/appliedblockchain/giano/tree/main/packages/connector).

## Installation

Published to **GitHub Packages** under the `@appliedblockchain` scope:

```ini
# .npmrc
@appliedblockchain:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${GITHUB_TOKEN}
```

```bash
npm install @appliedblockchain/giano-wallet-kit viem
```

The full wallet integration is described in
[`specs/INTEGRATION.md`](https://github.com/appliedblockchain/giano/blob/main/specs/INTEGRATION.md)
and
[`specs/WALLET-SDK-SPECS.md`](https://github.com/appliedblockchain/giano/blob/main/specs/WALLET-SDK-SPECS.md).

## Show a sign-in message

`describeSignInMessage` tells your sign screen how to show a `personal_sign` or `eth_sign` message that may be a Sign-In
with Ethereum (EIP-4361) message. Give it the text that `describePersonalMessage` returns:

```ts
import { describePersonalMessage, describeSignInMessage } from "@appliedblockchain/giano-wallet-kit";

const { body } = describePersonalMessage(message);
const signIn = describeSignInMessage({
  message: body,
  origin: request.dappOrigin,
  address: request.runtime.provider.getSmartAccount()?.address,
  chainId: request.chainId,
});
```

| `signIn.kind` | What to show |
|---|---|
| `"match"` | `mainText`, with the full message on demand |
| `"mismatch"` | One warning for each of `differences` (`field`, `message`, `request`), and the full message |
| `"other"` | The full message, as any other message |

Keep every warning outside a collapsed section. The conditions are in the
[developer guide](https://github.com/appliedblockchain/giano/blob/main/specs/DEVELOPER-GUIDE.md#sign-in-messages).
The function does not verify the nonce, the times or the signature: the application's server does.

## Name new passkeys after the user

An application can give a name for its user with the connector's `passkeyUserName` option. The kit
then names a passkey that the connect creates `<brand> · <name>`, where the brand is your
`branding.name`. This is off by default, because the user must see the name before the passkey is
created. To enable it:

1. Show `request.connect.newPasskeyName` on your connect screen when it is set. It is the full name,
   brand included. The kit sets it only when the application gave a valid name and one of the
   screen's actions creates a wallet.
2. Then set `appPasskeyNames` on `WalletHostProvider`, or in the options of `createWalletHost`.

```tsx
import type { WalletConfig } from "@appliedblockchain/giano-wallet-kit";
import { usePendingRequest, WalletHostProvider } from "@appliedblockchain/giano-wallet-kit/react";

export function App({ config }: { config: WalletConfig }) {
  return (
    <WalletHostProvider config={config} walletVersion="1.0.0" appPasskeyNames>
      <ConnectScreen />
    </WalletHostProvider>
  );
}

function ConnectScreen() {
  const request = usePendingRequest();
  if (request?.kind !== "connect") return null;
  const name = request.connect?.newPasskeyName;
  return (
    <div>
      {name ? <p>New passkey name: {name}</p> : null}
      <button type="button" onClick={request.approve}>Continue</button>
    </div>
  );
}
```

The kit checks the name again (1 to 120 characters, without control, formatting or line separator
characters) and ignores an invalid one. It uses the name only when the user chose the action that
creates a wallet, and never sends it to wallet-api, stores it or logs it. In every other case a new
passkey is named after the brand alone, except one created from a member invite, which is named
`<brand> · <invite label>`.

## Help the user reach the right account

With `accountSelection`, the connect screen can say who is signed in and always offer a new account,
and an application's `loginHint` and `prompt` (connector options) decide what comes first. It is off by
default, because your UI must render three things. To enable it:

1. Show `request.connect.selection` on your connect screen: `account` is who is signed in (its
   `credential` has the passkey's name, and is null when it could not be read), `differentAccount` is true
   when the application expects another account, and `lead` is the action to put first (`null`: none).
2. When `request.approveNewAccount` is set, show a button for it that says it creates a new account.
   It is set only with a session; without one, `approve` or `approveAlternative` already creates one.
3. Render the request kind `"account-mismatch"`, whose params are an `AccountMismatchNotice`: the user
   connected another account than the application expects. `approve` tries another passkey,
   `approveAlternative` connects this account anyway, and `reject` cancels the connect. **If you do not
   render it, the connect waits forever.**
4. Then set `accountSelection` on `WalletHostProvider`, or in the options of `createWalletHost`.

Keep every action on the screen, whatever the application sent. The hints are a help for the user, not a
security check: the application must check the address it gets.

## Open the pending members

An application can open only the member invites waiting for approval, with the connector's
`reviewPendingMembers()`. It is off by default, and the application then gets the error `4200`. To enable
it:

1. Render the request kind `"pending-members"`, and call `request.approve` when the user closes the
   screen. The application gets nothing back.
2. Build the screen on `useManagement()`: sign the user in when `state.view` is `"signed-out"`, show the
   rows of `state.pendingInvites` whose `status` is `"filled"`, and open one with
   `actions.startApproveInvite(id)`. While `state.pendingInvitesKnown` is false, the list was not read:
   do not say that no one is waiting. A row whose passkey is already in `state.owners` was approved, but
   saving it failed: offer `actions.saveUnsaved(owner)`, not a second approval.
   In the review, and on the member's waiting screen, show the fingerprint only when the flow's
   `fingerprintCheck` is true: a tenant can skip that check. Always show the flow's `warning`.
   The review opens at the step `preparing` while the kit reads the current setting. If the check is
   turned on while it is open, `approve()` returns to `confirm`, now with the fingerprint.
3. Then set `pendingMembers` on `WalletHostProvider`, or in the options of `createWalletHost`.

## Suggest using a phone

Set `passkeyDevicePreference: "prefer-mobile"` in the raw wallet config passed to
`resolveWalletConfig`, or in your custom `WalletConfig`. The kit passes it to the
shared API injection and every chain's provider. Omission or `"browser-default"`
retains the existing browser chooser. Unsupported values fail validation.

This is owned by the wallet deployment; an integrating dApp cannot override it
through the connector, request payload, or popup URL. Explain to users that the
browser may offer a phone/QR flow and that another available passkey can still
be selected. It is a suggestion, not a phone-only policy. Explicit current-device
and claim-device enrollment omits the suggestion for the new credential.

The hint is sent whatever device the user is on, because detecting a phone would mean UA sniffing. On a phone, the browser may offer another device first; the phone's own passkey stays selectable. If most of your users are on phones, keep `browser-default`.
