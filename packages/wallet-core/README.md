# @appliedblockchain/giano-wallet-core

The low-level Giano wallet library: an EIP-1193 provider backed by a passkey smart account
(viem), plus the provider-injection seam that connects it to a wallet-api. It runs inside a
wallet origin. Most wallets use it through
[`@appliedblockchain/giano-wallet-kit`](https://github.com/appliedblockchain/giano/tree/main/packages/wallet-kit);
use it directly only to build a wallet without the kit. dApps never install it; they use
[`@appliedblockchain/giano-connector`](https://github.com/appliedblockchain/giano/tree/main/packages/connector).

It is also the headless entrypoint for backends: see [Use it from a backend](#use-it-from-a-backend-headless).

## Installation

Published to **GitHub Packages** under the `@appliedblockchain` scope:

```ini
# .npmrc
@appliedblockchain:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${GITHUB_TOKEN}
```

```bash
npm install @appliedblockchain/giano-wallet-core viem
```

The full wallet integration is described in
[`specs/INTEGRATION.md`](https://github.com/appliedblockchain/giano/blob/main/specs/INTEGRATION.md)
and
[`specs/DEVELOPER-GUIDE.md`](https://github.com/appliedblockchain/giano/blob/main/specs/DEVELOPER-GUIDE.md).

## Use it from a backend (headless)

wallet-core is the headless entrypoint for backends and scripts. It imports in plain Node, as
ESM or CommonJS, with no DOM, no React and no RainbowKit. Its runtime dependencies are
`@appliedblockchain/giano-contracts`, `ox` and `uuid`, plus the `viem` peer.

A backend uses the account and management exports to:

- bind a Giano smart account to a known address (`toGianoSmartAccount` with `address`, which
  skips the on-chain address lookup),
- encode and decode the account's calls (`encodeCalls`, `decodeCalls`),
- build and sign UserOperations with a local-key owner (`signUserOperation`),
- call `isValidSignature` through the account's `abi`,
- read owner sets and encode owner changes (`readOwnerSet`, `encodeAddOwnerAddress`, …).

```ts
import { toGianoSmartAccount } from "@appliedblockchain/giano-wallet-core";
import { createPublicClient, http } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { sepolia } from "viem/chains";

const client = createPublicClient({ chain: sepolia, transport: http(rpcUrl) });
const account = await toGianoSmartAccount({
	client,
	owners: [privateKeyToAccount(ownerKey)],
	address: accountAddress,
	// The GianoFactory address in the chain configuration. Required even with `address`.
	factoryAddress,
});
const calls = await account.decodeCalls(userOperation.callData);
```

The passkey functions (the provider, `createWalletApiInjection`, `getCredential`,
`getWebAuthnAccount`, `passkeyCredentialGet`, `passkeyCredentialCreate`) call
`navigator.credentials` when they run, so they still need a browser. Importing them in Node is
safe.

`test/headless.test.ts` enforces this in CI. It fails when a browser, React or RainbowKit
package enters the dependency tree, when the build imports a package the manifest does not
declare, or when the built package cannot load and sign a UserOperation in a Node process with
no DOM globals.

## Create the provider

`createGianoProvider` takes one `chains` list, with everything the provider needs for a chain in one
entry, and returns the provider:

```ts
import { createGianoProvider } from "@appliedblockchain/giano-wallet-core";

const provider = createGianoProvider({
  initialChainId: base.id,
  chains: [{ chain: base, transport: http(rpcUrl), bundler, factoryAddress }],
  injection,
});
```

The list is checked when the provider is created. An empty list, a chain listed twice, an entry
without one of its four fields, an `initialChainId` that is not listed, or a chain with no fee
estimation throws there, and the message names the chain and the field. For the fees, give the
provider `estimateFeesPerGas(chainId)`, or give each bundler client its own
`userOperation.estimateFeesPerGas`.

The provider submits every user operation through the `bundler` of the current chain. The injection
(`GianoProviderInjection`) has only the hooks the provider calls: `getNameForCredential`,
`getCredentialInfo`, `onCredentialCreated`, `encodeUserId`, `onCredentialSignedIn`,
`getPublicKeyByCredentialId` and the optional `snapshotSession`.

Giano's own RPC methods are named `giano_*` (`giano_prepareUserOperation`,
`giano_signUserOperation`, `giano_sendSignedUserOperation`, `giano_signedCall`,
`giano_waitForUserOperationReceipt`). The provider refuses a method it does not serve with the
error `4200`; it forwards the read methods of the chain's node by a fixed list.

## Handle a wallet-api failure

Every failed call to wallet-api throws a `WalletApiError`, or one of its subclasses
(`WalletManagementApiError`, `SponsorshipRefusedError`). Compare its `code`: wallet-api's own code
when it sent one, `no-session` when the call needed a session and there was none,
`session-replaced` when a sign-in replaced the session while the call was in flight, and otherwise
the HTTP status as text. `status` is the HTTP status, when there was a response.

```ts
import { WalletApiError } from "@appliedblockchain/giano-wallet-core";

try {
  await api.completePendingAddition(id, { chainIds });
} catch (error) {
  if (error instanceof WalletApiError && error.code === "pending-expired") showExpired();
  else throw error;
}
```

A session that wallet-api refused is a `SessionEndedError`, not a `WalletApiError`: sign in again.

## What the package exports

The entry point exports a fixed list of names, pinned by `test/exports.test.ts`. The helpers the
package uses inside (the signature wrapping, the DER parser, the assertion functions) are not part
of it.

## Suggest using a phone

Set `passkeyDevicePreference: "prefer-mobile"` on both `createGianoProvider`
and `createWalletApiInjection` when constructing your wallet. Omit it (or use
`"browser-default"`) to retain the browser's normal chooser. The shared
`PasskeyDevicePreference` type is exported by wallet-core.

The preference adds WebAuthn's `hybrid` UI hint to initial registration,
authentication, and subsequent signatures, including restored sessions. Browsers
and operating systems may ignore it; local passkeys and security keys remain
eligible. It does not prove that a phone was used or control passkey syncing.
Cancellation never causes an automatic retry. Explicit current-device and
claim-device credential additions remain unhinted so the enrollment target
stays clear; existing owner signatures still use the preference.

The hint is sent whatever device the user is on, because detecting a phone would mean UA sniffing. On a phone, the browser may offer another device first; the phone's own passkey stays selectable. If most of your users are on phones, keep `browser-default`.

## Manage the owners of an account

wallet-core exports the building blocks for reading and changing the owner set of a
Giano smart account:

- `readOwnerSet(client, wallet)` reads the owners from the account contract on one chain.
- `encodeAddOwnerPublicKey(x, y)`, `encodeAddOwnerAddress(address)` and
  `encodeRemoveOwnerAtIndex(index, ownerBytes)` build the calldata of an owner change.
  The account sends it to itself, as an ordinary user operation.
- `publicKeyOwnerBytes(x, y)` and `addressOwnerBytes(address)` return an owner's
  on-chain encoding, which `encodeRemoveOwnerAtIndex` and `ownerFingerprint` take.
- `parseP256PublicKey(key)` turns a passkey's public key into the `(x, y)` coordinates
  that `encodeAddOwnerPublicKey` takes.

`parseP256PublicKey` accepts the shapes a key usually arrives in, as hex, a `Uint8Array`
or an `ArrayBuffer`:

- the SPKI key from `AuthenticatorAttestationResponse.getPublicKey()`
- an uncompressed point (`0x04 ‖ x ‖ y`, WebCrypto's `raw` export)
- the bare coordinates (`x ‖ y`, viem's `createWebAuthnCredential().publicKey`)

It throws `InvalidP256PublicKeyError` for any other shape, for another algorithm or
curve, for a compressed point, and for a point that is not on the P-256 curve.

```ts
import {
	encodeAddOwnerPublicKey,
	parseP256PublicKey,
} from "@appliedblockchain/giano-wallet-core";

const response = credential.response as AuthenticatorAttestationResponse;
const { x, y } = parseP256PublicKey(response.getPublicKey()!);
const data = encodeAddOwnerPublicKey(x, y);
// send { to: accountAddress, data } as a call of a user operation
```
