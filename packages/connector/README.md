# @appliedblockchain/giano-connector

The thin Giano SDK: connect any dApp to a deployed **Giano wallet origin** (popup) with
wagmi/RainbowKit integration. From 1.0.0 the default entry point contains **no WebAuthn,
credential-storage or bundler code** — all wallet trust lives in the Giano-shipped wallet
origin (`wallet.yourapp.com`) and the wallet-api behind it.

## Installation

Published to **GitHub Packages** under the `@appliedblockchain` scope:

```ini
# .npmrc
@appliedblockchain:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${GITHUB_TOKEN}
```

```bash
npm install @appliedblockchain/giano-connector viem
# for wagmi / RainbowKit integration:
npm install wagmi @rainbow-me/rainbowkit
```

`viem` is a required peer; `wagmi` and `@rainbow-me/rainbowkit` are optional peers.

> **Scope caveat:** routing the whole `@appliedblockchain` scope to GitHub Packages means the
> project cannot also fetch the public `@appliedblockchain/silentdatarollup-*` packages from
> npmjs (internal Giano devDependencies only — consumers never need them).

## Quick start

```ts
import { createGianoWalletProvider, createGianoConnector, giano } from '@appliedblockchain/giano-connector';
import { createConfig, custom } from 'wagmi';
import { baseSepolia } from 'wagmi/chains';

const provider = createGianoWalletProvider({
  walletUrl: 'https://wallet.yourapp.com',   // your deployed Giano wallet origin
  chain: baseSepolia,
});

// wagmi
const config = createConfig({
  chains: [baseSepolia],
  transports: { [baseSepolia.id]: custom(provider) },
  connectors: [createGianoConnector({ provider })],
});

// or RainbowKit
const wallet = giano({ provider });
```

What happens at runtime:

- `eth_call`, `eth_chainId` and other **read paths are answered dApp-side** (no popup).
- `eth_requestAccounts`, `eth_sendTransaction`, `personal_sign`, `eth_signTypedData_v4`
  open the wallet popup, where the user approves with a passkey on the wallet origin.
- The session (`accounts`, `chainId`) is cached in `localStorage`, so `eth_accounts`
  answers instantly across reloads without a popup.
- `giano_waitForUserOperationReceipt` polls the wallet-api's public receipt endpoint — dApps
  never need a bundler URL.
- Every method Giano adds is named `giano_*`: `giano_prepareUserOperation`,
  `giano_signUserOperation`, `giano_sendSignedUserOperation`, `giano_signedCall` and
  `giano_waitForUserOperationReceipt` were `eth_prepareUserOperation`, `eth_signUserOperation`,
  `eth_sendSignedUserOperation`, `signed_eth_call` and `waitForUserOperationReceipt` before
  release 10. The provider refuses a former name with `4200` and names the new one. A wallet on
  release 10 still accepts the former names from a release 9 connector, until the next major.
- A `giano_*` method the provider does not know is refused with `4200`, and is never sent to
  the chain's node. The wallet refuses every method it does not serve, with `4200` too.
- The handshake carries this package's own version. There is no `sdkVersion` option.
- A session stored by a connector older than the per-chain session keys (under the single key
  `giano:sdk:session`) is not read: the user connects once more.
- `wallet_sendCalls` (EIP-5792) opens the wallet popup for a batch of up to 10 calls: one
  review, one passkey prompt, one user operation that executes every call or none.
  `wallet_getCallsStatus` and `wallet_getCapabilities` are answered without a popup, so viem's
  `sendCalls` and `waitForCallsStatus` work unchanged. See `specs/INTEGRATION.md`, "Batches".

### Chains

The `chain` you pass is **declared to the wallet origin** in the popup handshake, and the wallet
grants it or refuses the connection outright. Naming it is mandatory and costs nothing — the
parameter was already required; there is no default chain anywhere.

- The chain is **fixed for the provider's life**. To address another chain, construct another
  provider — two instances against the same wallet origin coexist with separate sessions and
  caches. `provider.chainId` is the granted chain; `provider.supportedChainIds` lists every
  chain the wallet origin advertised on the last connect.
- If the wallet origin does not serve your chain, connecting rejects with
  `UnsupportedChainError` (EIP-1193 code `4902`) carrying `requestedChainId` and
  `supportedChainIds` — permanent, resolved by the wallet operator. A `4901` means the chain is
  served but temporarily unreachable, and is worth retrying.
- `wallet_switchEthereumChain` / `wallet_addEthereumChain` are refused with `4200`, and the
  wagmi connector's `switchChain` throws a typed `UnsupportedChainSwitchError` — build chain
  pickers by constructing a provider per chain, not by switching.
- The same passkey controls the **same smart-account address on every chain the wallet origin
  serves**; the account deploys lazily on each chain with its first transaction there.

### Open the wallet's own screens

```ts
await provider.openWalletManagement(); // the user's passkeys, addresses and members
await provider.reviewPendingMembers(); // only the members waiting for the user's approval
```

Call them from a user gesture. Both take nothing and resolve with nothing when the user closes the screen:
your application does not learn who is waiting or what the user decided. `reviewPendingMembers()` opens
the review at once when one member is waiting, and rejects with `4200` when the wallet has no such
screen. Offer `openWalletManagement()` from a new click then: the browser usually blocks a popup opened
from the `catch`. Both reject with `4001` when the user closes the window. See `specs/INTEGRATION.md`,
"Member invites".

### Help the user reach the right account

The person using your application may not be the one signed in to the wallet. Say what you know, and
the wallet guides them:

```ts
let user: { walletAddress?: string } | undefined; // your application's own session

const provider = createGianoWalletProvider({
  walletUrl: 'https://wallet.yourapp.com',
  chain: baseSepolia,
  loginHint: () => user?.walletAddress, // the account you expect
  prompt: () => (user && !user.walletAddress ? 'create' : undefined), // a new user
});
```

- `loginHint` is the wallet address you expect. The wallet tells the user when another account is
  signed in, and again if they pick another account's passkey.
- `prompt: 'create'` leads with "Create a new account", also when someone is signed in.
  `prompt: 'select_account'` lets the user choose an account.
- Both guide the user and decide nothing. **Check the address you get back**: the user can still
  connect another account.
- A function is read at each connect and must be synchronous. For a single connect, pass
  `params: [{ loginHint, prompt }]` with `eth_requestAccounts`; these win over the options.
- An invalid value never fails the connect: the SDK leaves it out and warns in the console.

See `specs/INTEGRATION.md`, "Reaching the right account".

### Sign the user out

The user has two sessions: yours, and Giano's on the wallet origin. `disconnect()` ends yours alone, so
on a shared browser the next person finds the previous user's Giano account signed in. End both on your
own sign-out:

```ts
const { ended } = await provider.signOut();
```

- It opens no popup and needs no user gesture, so it also works on an inactivity timeout. The request
  survives a redirect started right after the call.
- Your application is always disconnected. `ended` is `false` when the end of the Giano session could not
  be confirmed: the wallet service did not answer, the wallet is older than this feature, or the user
  closed a wallet window in which they may have signed in again. Tell the user. After a failed request,
  calling `signOut()` again retries.
- A connect that is still finishing when you call `signOut()` or `disconnect()` rejects.
- It ends the session on this browser only. **Applications that share the wallet share the session**, so
  the user is signed out of Giano for all of them.
- With a provider for each chain, call `signOut()` on one and `disconnect()` on the others.
- Your origin must be in the tenant's `corsOrigins`, as for transaction receipts. Without it, the session
  ends but `ended` is `false`, because the browser hides the answer.
- **With wagmi or RainbowKit, call wagmi's `disconnect` as well.** wagmi's `disconnect` alone keeps the
  Giano session, and `signOut()` alone leaves `useAccount()` showing the account:

  ```ts
  const { ended } = await provider.signOut();
  await disconnectAsync(); // from wagmi's useDisconnect()
  ```

See `specs/INTEGRATION.md`, "Signing the user out".

### Name the user's passkey

The user's password manager shows a new passkey under your wallet's brand, for example "Portafino".
Give the provider a name the user recognises, such as their email, and a passkey created by a
connect is named `<brand> · <name>`: "Portafino · maria@example.com".

```ts
let currentUser: { email: string } | undefined; // your application's own session

const provider = createGianoWalletProvider({
  walletUrl: 'https://wallet.yourapp.com',
  chain: baseSepolia,
  passkeyUserName: () => currentUser?.email, // or a plain string
});
```

- A function is read at each connect, so you can create the provider before the user signs in to
  your application. It must be synchronous. Return `undefined` when you have no name.
- The brand always comes first, and you cannot change it. The wallet shows the user the full name
  before they create the passkey.
- A name is 1 to 120 characters after trimming, with no control, formatting or line separator
  characters. An invalid name never fails the connect: the SDK leaves it out and warns in the
  console, without printing it.
- Without a valid name, the passkey is named after the brand alone. So is a passkey that the user
  adds later, because Giano does not store the name. A wallet that does not support the option, such
  as an older one, ignores it.
- **The name becomes visible in the user's password manager**, which may sync it to other devices or
  share it with other people. Choose a name your user expects to see there.
- The name is set when the passkey is created. It cannot be changed afterwards.
- Provide a name for every user: two passkeys without one look the same in the password manager.

### Popup requirements

- Call `connect()` / `eth_requestAccounts` from a **user gesture** (Safari blocks popups
  otherwise; the SDK opens `about:blank` synchronously and navigates after).
- Do **not** send `Cross-Origin-Opener-Policy: same-origin` from the dApp — it severs
  `window.opener` and the transport times out. Use `same-origin-allow-popups`.
- Popup blocked → typed `TransportError` with code `POPUP_BLOCKED`; user rejection →
  `TransportRpcError` with EIP-1193 code `4001`.

## Migrating from 0.x (embedded mode)

In 0.x your application WAS the wallet: your origin owned the passkeys and your bundle
carried the signing code. That model is **gone** — this package no longer ships it, in any
subpath. To migrate:

1. Deploy the Giano containers (`giano-wallet-api`, `giano-wallet-web`) in your stack —
   see `deploy/docker-compose.reference.yml` in the Giano repo.
2. Replace `createGianoProvider({ bundler, injection, … })` with
   `createGianoWalletProvider({ walletUrl, chain })`.
3. Delete your `GianoProviderInjection` implementation, WebAuthn plumbing and bundler
   client — the wallet origin owns all of it now.

⚠️ Passkeys are bound to the origin that created them: wallets created in embedded mode
(RP = your dApp origin) are not automatically usable from the wallet origin. Related
Origin Requests (`/.well-known/webauthn`) can bridge specific origins — see the Giano
integration docs.

## Entry points

| Import | Contents |
| --- | --- |
| `.` | provider and connector: `createGianoWalletProvider`, `createGianoConnector`, `giano`, transport errors | 
