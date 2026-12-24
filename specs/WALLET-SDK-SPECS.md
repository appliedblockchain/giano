# Giano wallet-kit — API specification

The client-facing API of wallet-kit ("the kit") specified by
[`WALLET-SDK-REQUIREMENTS.md`](./WALLET-SDK-REQUIREMENTS.md): the functions, types and state a
client writes against to build a Giano **wallet origin** — Giano's Stock Wallet and a
BYO Wallet alike.

This document describes **what a client calls and what it gets back**, with usage examples. It
contains no implementation — every code block is a client using the kit, or a type the kit exports.
The type declarations are the API contract; the surrounding examples show how a Wallet Origin app is
assembled from them. The kit is **headless**: it owns the orchestration and emits state and actions;
the client owns every pixel.

Status: **draft, in review.** Names and shapes are the proposed surface, not yet published.

> **Relationship to the requirements.** Each section notes the `WK-nn` it realises. The invariants
> the kit holds by construction ([requirements §5](./WALLET-SDK-REQUIREMENTS.md)) are not the
> client's to uphold — they are the reason the surface looks the way it does.

---

## Contents

1. [Packages and entry points](#1-packages-and-entry-points)
2. [Configuration](#2-configuration)
3. [Runtimes](#3-runtimes)
4. [The host and consent](#4-the-host-and-consent)
5. [The wallet-management controller](#5-the-wallet-management-controller)
6. [Sponsorship pre-flight](#6-sponsorship-pre-flight)
7. [The React adapter](#7-the-react-adapter)
8. [End to end: a wallet origin, whole](#8-end-to-end-a-wallet-origin-whole)
9. [Errors](#9-errors)

---

## 1. Packages and entry points

The kit ships one package with two entry points (WK-22, WK-23):

| Import | What it is | Depends on a framework? |
|---|---|---|
| `@appliedblockchain/giano-wallet-kit` | The framework-free core: config, runtimes, host, management controller. | No |
| `@appliedblockchain/giano-wallet-kit/react` | Thin React hooks over the core. Adds no capability the core lacks. | React |

A vanilla-DOM wallet imports only the core. A React wallet imports the core for wiring and the
`/react` entry for rendering. The dApp side is a different package entirely
(`@appliedblockchain/giano-connector`) and is not covered here.

Both entry points, like those of every published Giano package, export a fixed list of names. A test
in each package (`test/exports.test.ts`) pins the list, types included, so a name enters or leaves
the interface only by a change someone reviews. Nothing is exported with `export *`.

---

## 2. Configuration

Realises WK-06, WK-07. The client supplies configuration; the kit validates it and fails fatally,
naming the chain and field, on anything incomplete.

```ts
import type { WalletConfig, WalletChainConfig } from '@appliedblockchain/giano-wallet-kit'

interface WalletConfig {
  /** Base URL of the wallet-api; '/api' when proxied same-origin. */
  walletApiUrl: string
  /** dApp origins allowed to open this wallet. Empty = none (fail closed). From `/v1/tenant-config`. */
  allowedDappOrigins: string[]
  /** The WebAuthn relying-party id — the wallet origin's hostname. From `/v1/tenant-config`. */
  rpId: string
  /** From `/v1/tenant-config`. */
  branding: { name: string; logoUrl?: string }
  /** The closed list of chains this wallet serves. Never empty. */
  chains: WalletChainConfig[]
  /** Owned by the wallet deployment, never by the dApp. 'prefer-mobile' adds WebAuthn's
   *  `hints: ["hybrid"]`; omitted = 'browser-default'. */
  passkeyDevicePreference?: 'browser-default' | 'prefer-mobile'
}

interface WalletChainConfig {
  chainId: number
  name: string          // human-readable; named on every consent screen
  rpcUrl?: string                   // defaults to `${walletApiUrl}/v1/rpc/${chainId}` — wallet-api's read relay;
                                    // set only to dial a node directly (dev)
  bundlerUrl?: string               // defaults to `${walletApiUrl}/v1/bundler/${chainId}` — wallet-api's
                                    // session-bound JSON-RPC relay; set only to dial a bundler directly (dev)
  factoryAddress: `0x${string}`
  sponsorship: 'service' | 'test-paymaster' | 'off'
  paymasterServiceUrl?: string      // defaults to `${walletApiUrl}/v1/paymaster`
  testPaymasterAddress?: `0x${string}`
  nativeCurrency?: { symbol: string; decimals: number; name?: string }  // what `value` is in; default ETH / 18
}
```

**Usage — construct it directly:**

```ts
const config: WalletConfig = {
  walletApiUrl: '/api',
  allowedDappOrigins: ['https://app.example.com'],
  rpId: 'wallet.example.com',
  branding: { name: 'Example Wallet' },
  chains: [
    { chainId: 8453, name: 'Base', factoryAddress: '0x26dC…', sponsorship: 'service' },
    // rpc and bundler: wallet-api's relays, by default — a chain needs only its id
  ],
}
```

**Usage — load the stock `/config.json` shape** (convenience helper). The file is
`{ "chains": [...], "walletApiUrl": "/api" }`: the chains come from the `chains` list only, and a
wallet that serves one chain lists one. The former single-chain shape, with `chainId`, `rpcUrl` and
the other fields of a chain at the top level, was removed in release 10: `resolveWalletConfig` and
the loader refuse it with a message that names the fields found and the shape to use, and a file
with no `chains` list is refused too.

```ts
import { loadWalletConfig } from '@appliedblockchain/giano-wallet-kit'

const config = await loadWalletConfig()          // fetches and validates /config.json,
                                                 // then reads the tenant's settings from wallet-api
```

The file holds no tenant settings. After it, the loader reads `${walletApiUrl}/v1/tenant-config`.
wallet-api answers with the `allowedDappOrigins`, `branding` and `rpId` of the tenant that owns the
page's host, and these are the only source of the three values. When the host is no tenant (404),
or the request fails in any other way (a network error, more than 5 seconds, another status, a body
of another shape), the loader logs a warning and keeps the defaults: no dApp, the page's host name
as `rpId`, and the brand name "Giano". wallet-api resolves the tenant by the request's
`Host`, so `walletApiUrl` must be on the wallet's own origin. One wallet-web container can
therefore serve several tenant hosts, each with its own values.

---

## 3. Runtimes

Realises WK-01…WK-05. `createWalletRuntimes` turns validated config into **per-chain runtimes**,
built lazily and memoised, over **one shared** wallet-api session. Everything chain-bound — bundler,
fee estimation, paymaster hooks, provider, sponsorship pre-flight — lives on the runtime; the client
never wires a bundler or resolves a fee itself, and so cannot get the fee-before-paymaster ordering
wrong.

```ts
import { createWalletRuntimes } from '@appliedblockchain/giano-wallet-kit'
import type { WalletRuntimes, WalletRuntime, SponsorshipPreflight } from '@appliedblockchain/giano-wallet-kit'

interface WalletRuntimes {
  readonly servedChainIds: readonly number[]
  /** Built on first use, then memoised. */
  runtimeFor(chainId: number): WalletRuntime
  descriptorFor(chainId: number): WalletChainConfig
}

interface WalletRuntime {
  readonly chainId: number
  readonly chainName: string
  /** The EIP-1193 provider for this chain (from giano-wallet-core). */
  readonly provider: GianoProvider
  /** The shared wallet-api session, held once across all runtimes. */
  readonly injection: WalletApiInjection
  /** Whether the account has code on this chain; null when the chain could not be read. */
  isAccountDeployed(address: `0x${string}`): Promise<boolean | null>
  /**
   * Answered before any approve button or passkey prompt is offered. Given the calls of a batch,
   * it asks once about the one user operation they make — see §6.
   */
  checkSponsorship(tx: TransactionRequest | readonly TransactionRequest[]): Promise<SponsorshipPreflight>
  /** What `value` is denominated in on this chain (from the chain config; ETH / 18 by default). */
  readonly nativeCurrency: { symbol: string; decimals: number; name?: string }
  /** A human-readable account of a request — see §3.1. Never rejects. */
  describeTransaction(tx: TransactionRequest): Promise<TransactionDescription>
  /** One description per call of a batch, in order — see §3.1. Never rejects. */
  describeCalls(calls: readonly TransactionRequest[]): Promise<TransactionDescription[]>
}

type TransactionRequest = { to?: `0x${string}`; value?: bigint | `0x${string}`; data?: `0x${string}` }
```

**Usage:**

```ts
const runtimes = createWalletRuntimes(config)

runtimes.servedChainIds                         // e.g. [8453, 84532]
const runtime = runtimes.runtimeFor(8453)       // built here, reused next time

const token = runtime.injection.getSessionToken()   // null when signed out
const deployed = await runtime.isAccountDeployed('0x1234…')   // true, false, or null when unreadable
```

### 3.1 Transaction descriptions

`describeTransaction` is what the review screen renders **before** it offers approval: the
application's own explanation of the call, or an honest "cannot be explained". The runtime fetches the
tenant's transaction display mappings from wallet-api (`GET /v1/tx-mappings?chainId=`, tenant by
Origin, cached 60 s, stale-on-failure), merges them with the library's built-in generic ERC-20 /
ERC-721 mappings, resolves token symbols and decimals through its own chain client (bounded, cached),
names native amounts in `nativeCurrency`, and hands all of it to
`@appliedblockchain/giano-tx-describe` — a library that depends on nothing else in Giano and does no
I/O of its own.

```ts
import type { TransactionDescription } from '@appliedblockchain/giano-wallet-kit'

type TransactionDescription =
  | {
      kind: 'described'
      intent: string                                  // "Send 10.5 USDC to 0x1234…abcd"
      fields: { label: string; value: string; kind: 'address' | 'amount' | 'token-amount' | 'text'; address?: string }[]
      source: 'mapping' | 'generic' | 'native'        // tenant mapping / built-in by selector / value transfer
      contract: string; functionSignature: string | null; selector: string | null
      metadata?: { contractName?: string; owner?: string }
      warnings: { code: 'generic-interface' | 'token-unresolved' | 'mappings-unavailable' | 'interpolation-failed' | 'engine'; message: string }[]
      raw: { to: string | null; value: string; data: string }
    }
  | {
      kind: 'unknown'
      reason: 'no-mapping' | 'decode-failed' | 'contract-creation'
      selector: string | null; contract: string | null
      warnings: …; raw: { to: string | null; value: string; data: string }
    }
```

What a Wallet Origin app owes the user, and what the Stock Wallet does: lead with `intent` and `fields`;
flag `source: 'generic'` as an unverified reading; show `raw.data` **only** for `kind: 'unknown'`,
under a warning that says so; and render no approve control until this has settled *and* the
sponsorship pre-flight has answered (§6). Nothing on this path rejects — a mapping fetch that fails
leaves the built-ins with a `mappings-unavailable` warning, a token read that fails leaves an
unscaled amount with `token-unresolved`.

**Batches.** `describeCalls(calls)` is the same operation for the calls of a batch
(`wallet_sendCalls`, §4). It resolves to one description per call, in the order given, each exactly
as `describeTransaction` would describe that call alone. It fetches the tenant's mappings at most
once for the whole batch and shares the cache with `describeTransaction`. It never rejects: a call
that cannot be described comes back as `kind: 'unknown'`, and the other calls keep their
descriptions.

```ts
const descriptions = await pending.runtime.describeCalls(pending.calls)   // a 'transaction' request
// descriptions[i] describes pending.calls[i]
const unknown = descriptions.flatMap((d, i) => (d.kind === 'unknown' ? [i + 1] : []))
if (unknown.length > 0) warnAboveTheBatch(unknown)   // "Call 2 cannot be explained", before any approve control
```

What a wallet UI owes the user for a batch, and what the stock wallet does:

- show the number of calls, then each call in order with its own description;
- show the network, the requesting origin, the sponsorship status and the approve control once;
- show the total native value when any call carries value;
- when any call is `unknown`, show the "cannot be explained" warning above the batch, naming each
  unknown call by its position, and show that call's raw data;
- render no approve control until every description has settled and the pre-flight has answered
  for the whole batch (§6).

---

## 4. The host and consent

Realises WK-08…WK-12. `createWalletHost` wires the popup transport — origin pinning, chain
negotiation, the consent gate, and Giano's own `giano_openWalletManagement`,
`giano_reviewPendingMembers` and `giano_inviteMember` methods — and exposes the pending
request as **subscribable state**. The host awaits the user's decision; the client renders the
request and calls its actions: `approve()` / `reject()` on a request for consent, `close()` on a
notice or a screen. A rejection becomes EIP-1193 `4001`; the client writes no transport code.

**Declared screens.** A wallet UI says which request kinds it renders, and the host raises no other:

```ts
createWalletHost({
  runtimes, config, walletVersion,
  /** Required. The request kinds this UI has a screen for. */
  screens: ['connect', 'transaction', 'sign', 'manage', 'refusal'],
  /** Optional: names for the passkeys a connect creates; see the wallet-kit README. */
  appPasskeyNames: false,
  /** Optional: the wallet origin invite links point at. Defaults to the page's origin. */
  walletOrigin: 'https://wallet.example.com',
})
```

`screens` takes any of `SCREEN_KINDS`: `connect`, `transaction`, `sign`, `manage`, `invite`,
`refusal`, `created`, `account-mismatch`, `pending-members`. `createWalletHost` throws when it is
missing or names a kind the kit does not have, with the kinds in the message. An empty list is
allowed: the host then serves only what needs no screen.

| Kind not declared | What the host does |
|---|---|
| `connect`, `transaction`, `sign`, `manage`, `invite`, `pending-members` | Refuses the methods that need the screen with `4200`, before the grant check and before any request is raised. `giano_inviteMember` carries `data.reason: "invites-not-enabled"`. |
| `created` | Skips the naming step after a connect that created a wallet. |
| `account-mismatch` | Does no account selection: no `offer.selection`, and no notice when the account is not the application's `loginHint`. |
| `refusal` | Answers the application at once when a connect is refused after approval. |

A UI therefore never receives a request it would show as something else. The former options
`nameNewPasskeys`, `accountSelection` and `pendingMembers` are gone: declaring `created`,
`account-mismatch` and `pending-members` replaces them.

```ts
import { createWalletHost } from '@appliedblockchain/giano-wallet-kit'
import type { WalletHost, PendingRequest } from '@appliedblockchain/giano-wallet-kit'

interface WalletHost {
  /** Attach transport listeners and announce readiness to the opener. */
  start(): void
  stop(): void
  /** The single-slot pending-request queue. */
  readonly requests: {
    readonly current: PendingRequest | null
    subscribe(listener: (pending: PendingRequest | null) => void): () => void
  }
  /** The pinned dApp origin, or null before the handshake. */
  readonly dappOrigin: string | null
}

/** What every pending request carries. */
interface PendingRequestBase {
  method: string
  dappOrigin: string
  chainId: number
  chainName: string           // every screen names the chain
  runtime: WalletRuntime
}

/**
 * A union on `kind`. Each member has its payload under a typed field and only its own actions, so
 * a view narrows on `kind` and reads without a cast.
 */
type PendingRequest =
  // ── requests for consent: approve or reject ──
  | PendingRequestBase & { kind: 'connect'; offer: ConnectOffer;
      approve(): void; reject(): void
      approveAlternative?(): void    // approves with the offer's other choice
      approveNewAccount?(): void }   // with a session and account selection: start a new account
  | PendingRequestBase & { kind: 'transaction'; calls: readonly RequestCall[]; params: unknown;
      approve(): void; reject(): void
      sessionEnded(): void }         // answers 4100 (the wallet session ended), not 4001
  | PendingRequestBase & { kind: 'sign'; params: unknown; calls?: readonly RequestCall[];
      approve(): void; reject(): void }   // `calls`: those of a user operation to sign, when it has them
  | PendingRequestBase & { kind: 'invite'; label: string; approve(): void; reject(): void }
  | PendingRequestBase & { kind: 'account-mismatch'; notice: AccountMismatchNotice;
      approve(): void; approveAlternative(): void; reject(): void }
  // ── notices and screens: only close ──
  | PendingRequestBase & { kind: 'refusal'; notice: RefusalNotice; close(): void }
  | PendingRequestBase & { kind: 'created'; notice: PasskeyCreatedNotice; close(): void }
  | PendingRequestBase & { kind: 'manage'; close(): void }
  | PendingRequestBase & { kind: 'pending-members'; close(): void }

/** One member by its kind: PendingRequestOf<'transaction'>. Each also has a name: PendingConnect,
 *  PendingTransaction, PendingSign, PendingInvite, PendingAccountMismatch, PendingRefusal,
 *  PendingCreated, PendingManage, PendingMembersReview. */
type PendingRequestOf<K extends ScreenKind> = Extract<PendingRequest, { kind: K }>

/** What approving a connect signs in with, and the alternative the screen may offer. With account
 *  selection it also carries `selection`, and with app passkey names `newPasskeyName`. */
type ConnectOffer =
  | { primary: 'session'; alternative: 'other-passkey' }
  | { primary: 'held-passkey'; alternative: 'new-wallet' }
  | { primary: 'default'; alternative: 'held-passkey' }

/** One call, normalised. `to` is absent only for an eth_sendTransaction that creates a contract. */
type RequestCall = { to?: `0x${string}`; value: `0x${string}`; data: `0x${string}` }
```

**Usage — a vanilla wallet origin's whole request loop:**

```ts
const host = createWalletHost({
  runtimes, config, walletVersion: packageJson.version,
  screens: ['connect', 'transaction', 'sign', 'manage'],   // exactly the cases below
})
host.start()

host.requests.subscribe((pending) => {
  if (!pending) return renderIdle()
  switch (pending.kind) {
    case 'connect':     return renderConnect(pending)      // "Connect your account" → pending.approve()
    case 'transaction': return renderReview(pending)       // describeCalls(pending.calls) (§3.1) + sponsorship pre-flight (§6)
    case 'sign':        return renderSign(pending)         // show the payload
    case 'manage':      return renderManagement(pending)   // mount the management controller (§5)
  }
})
```

The client decides what a consent screen looks like; the kit decides *when* one is required and what
it is about. A `manage` request resolves — `pending.close()` — when the user closes the management
view, which is what returns nothing to the calling application (WM-40). The same holds for
`pending-members`. Neither has `reject`: a screen the user closes is not a refusal.

**Batches (`wallet_sendCalls`, EIP-5792).** An application can ask for several calls as one atomic
batch. The host treats the request as a `transaction` consent, exactly like `eth_sendTransaction`:
it needs the origin's connection grant, it restores a lost account without a prompt (WK-12), and it
refuses a batch in which any call targets the account itself with calldata, before consent and
again after it.

A `transaction` request carries `calls` for both methods: one entry for `eth_sendTransaction`,
every call of the batch for `wallet_sendCalls`. A view therefore renders one shape, and a single
transaction is a batch of one. `params` stays as the application sent it. `calls` is always set on
a `transaction`: the kit no longer reads calls off `params` for a request that has none.

Before it raises consent for a batch, the host checks the request with wallet-core's
`checkSendCallsRequest`, so the user is never shown an approve control for a request that would
fail. A refusal carries the EIP-5792 code:

| Refused when | Code |
|---|---|
| the request is malformed, or its `version` is not `2.0.0` | `-32602` |
| `chainId` is not the session's chain | `5710` |
| `from` names an account other than the connected one | `4100` |
| it has no call | `-32602` |
| it has more than 10 calls (`MAX_BATCH_CALLS`) | `5740` |
| a call has no `to` (a contract creation) | `-32602` |
| it carries an `id` chosen by the application | `-32602` |
| a capability, on the request or on a call, is not marked `optional` | `5700` |

A capability marked `optional: true` is ignored. That includes `paymasterService` (ERC-7677): the
tenant's sponsorship rules decide who pays, not the application. `atomicRequired` may be true or
false, because every batch is atomic.

After approval the host does not forward the application's request. It forwards a request built
from the calls the consent screen showed, with `from` set to the account they were checked against,
so the provider submits exactly what the user saw and refuses the batch if it holds another account
by then. The provider submits the calls as one user operation (`executeBatch`), signed with one
passkey prompt, and answers `{ id }`, where `id` is the user operation's hash.

**Account selection.** When `screens` has `account-mismatch`, a `connect` request carries
`offer.selection`: the account signed in (address and registry row), whether the application expects
another one, and the action to lead with. With a session it also has `approveNewAccount`. The host reads
the application's `loginHint` and `prompt` from the `eth_requestAccounts` params, ignores invalid values,
and never passes them to the provider. When the account a connect gives is not the `loginHint`, the host
publishes an `account-mismatch` request, with the two accounts in its `notice`, before it records a
grant or answers, and relays no `accountsChanged` meanwhile. A UI that does not declare the screen gets
none of this, so a connect is never left waiting on a request nobody renders.

**Sign-out handle.** The host answers `giano_getSignOutHandle` with the session's sign-out handle, or null
when there is none, with no screen. When wallet-api could not answer it fails with `-32603`, so that the
connector asks again later. It needs the origin's connection grant. The handle can end that one session
(`POST /v1/sessions/revoke`) and do nothing else; the connector uses it for `signOut()`.

**A session wallet-api refuses.** Before a `connect` request, the host checks a stored session with
wallet-api, with or without account selection. A refused one, as an application's `signOut()` leaves
behind, is not offered: the request is the one of a signed-out wallet. When wallet-api does not answer
within 5 seconds, the session is offered.

**Connection grants (WK-34).** The host keeps the dApp origins the user connected in the wallet
origin's `localStorage`, one key per origin (`giano:connection-grant:<origin>`). A grant and a
revoke each write only their own key, so two popups cannot overwrite each other's change. A grant is
recorded when the user approves a `connect` request and the provider returns an account. It names
the wallet in use then (its external user id), and holds only while that wallet is still the one in
use: after a sign-in with another passkey, every origin connected to the previous wallet has no
grant until it connects again. A grant saved before grants named a wallet is not honoured. If the
storage refuses that write, the host answers `-32603` and records nothing: a grant kept only in the
popup's memory would outlive a revoke made in another popup. `wallet_revokePermissions` from that
origin removes the grant; if the storage refuses that write, the host answers `-32603`, and the popup
stops serving the origin. An origin with no grant gets `[]` from
`eth_accounts` and EIP-1193 `4100` from every account method: the signing and transaction methods,
`giano_prepareUserOperation` and `giano_sendSignedUserOperation`. That `4100` carries
`data: { reason: "not-connected" }` (`NOT_CONNECTED_REASON` in `giano-wallet-transport`), because the
host also answers `4100` to a refused self-call and to an ended wallet session. The connector drops
its cached connection only on the marked one (`isNotConnectedError`). The host checks the grant before it
restores the account (WK-12), so a refused origin never receives an `accountsChanged` event. Another
popup can revoke the grant while a request waits, so the host checks it again after the restore and
again after consent, with no await between that last check and the provider call. A revoke that
arrives while the provider itself waits, during the passkey ceremony, does not stop that request. The
event relay also checks the grant each time `accountsChanged` fires, because the management view can
sign in for an origin with no grant. A first connect emits before its grant exists, so the dApp
reads the accounts from the `eth_requestAccounts` result. `giano_restoreAccount` is the host's own
call and is refused (`4200`) when an application sends it.

**Method names.** Every method Giano adds to the standard wallet interface is named `giano_*`, and
`giano-wallet-transport` holds the one table of them with their traits (`WALLET_METHOD_TABLE`). Five
had other names before release 10:

| Name | Former name |
|---|---|
| `giano_signedCall` | `signed_eth_call` |
| `giano_prepareUserOperation` | `eth_prepareUserOperation` |
| `giano_signUserOperation` | `eth_signUserOperation` |
| `giano_sendSignedUserOperation` | `eth_sendSignedUserOperation` |
| `giano_waitForUserOperationReceipt` | `waitForUserOperationReceipt` |

The host maps a former name to its `giano_*` name before any check (`canonicalWalletMethod`), so it
gets the same grant, consent and parameter checks. The former names are accepted for release 10 only,
for applications still on the connector of release 9; the connector of release 10 sends the new names.

**Unknown methods.** The host serves the methods of the table, and forwards the read methods of the
chain's node by a fixed list (`WALLET_CHAIN_READ_METHODS`, the list wallet-api's read relay serves).
Any other name is refused with `4200` before a request is raised or the provider is called. Nothing
reaches the node by default.

**The handshake.** `walletVersion` is required: the wallet UI's own version, never a constant of the
kit. The handshake carries no `capabilities`. A handshake of another protocol version is answered with
a nack whose reason is `protocol-version` ([`MULTICHAIN_SPECS.md`](./MULTICHAIN_SPECS.md) §5.1).

---

## 5. The wallet-management controller

Realises WK-16…WK-21. `createManagementController` drives the whole of wallet management as a
headless state machine. It reads the owner set from the chain, reconciles it against the registry,
and runs the add/remove/handoff and member-invite flows — holding every ordering invariant (chain-before-registry,
per-chain index re-read, fingerprint recompute) inside itself. The client renders `state` and calls
actions; it never constructs an owner-set operation.

```ts
import { createManagementController } from '@appliedblockchain/giano-wallet-kit'
import type { ManagementController, ManagementState, OwnerRow, ManagementFlow } from '@appliedblockchain/giano-wallet-kit'

interface ManagementController {
  readonly state: ManagementState               // state.flow is the active flow: act within it
  subscribe(listener: (state: ManagementState) => void): () => void
  load(): Promise<void>

  // ── sign-in (WM-57) ──
  signIn(): Promise<void>                       // discoverable: a passkey this device already holds
  createWallet(): Promise<void>                 // a new passkey and wallet: signIn() cannot create one
  logout(): Promise<void>
  logoutAll(): Promise<void>                    // every device holding a session for this user (G5)

  // ── the set ──
  rename(credentialId: string, name: string | null): Promise<boolean> // true when wallet-api saved it
  saveUnsaved(owner: OwnerRow, name?: string | null): Promise<boolean> // an owner added on-chain whose save failed

  // ── start a flow (each drives its own sub-state, below) ──
  startAddThisDevice(): void                    // WM-14
  startAddSecondDevice(): void                  // WM-18…WM-23
  startAddAddress(): void                       // WM-24…WM-26
  startRemove(owner: OwnerRow): void            // WM-27…WM-32
  startClaimOnThisDevice(code?: string): void   // the NEW device's side of a handoff; code from a pairing link

  // ── member invites (openspec member-invites; refused unless the tenant turned them on) ──
  createInvite(label: string): Promise<{ inviteUrl: string; expiresAt: string }>
  startApproveInvite(id: string): void          // a waiting invite, with the warning and, when the flow's
                                                // fingerprintCheck is true, its fingerprint; `preparing`
                                                // until the tenant's setting is read
  cancelInvite(id: string): Promise<boolean>    // an unused invite, or refuse one waiting
  joinFromInvite(inviteToken: string): void     // the member's side, from the link's token

  // leaving a flow is the flow's own action: state.flow.dismiss()
  destroy(): void                               // stop timers, drop listeners (idempotent)
}

interface ManagementState {
  view: 'signed-out' | 'loading' | 'set' | 'unreadable' | 'flow'
  walletAddress: `0x${string}` | null
  /** The owner set read from the reference chain, joined to the registry by owner bytes. */
  owners: OwnerRow[]
  /** Registry rows the chain does not back — shown as NOT owners, never omitted (WM-04). */
  strays: OwnerRow[]
  /** True when served chains disagree on the owner set — a problem, not a list (WM-06). */
  divergent: boolean
  /** True when wallet-api could not say which owners are passkeys whose save failed. */
  unsavedUnknown: boolean
  /** Per-chain deployment/readability, so the client can say "unreachable" vs "one credential". */
  chains: { chainId: number; chainName: string; deployed: boolean | null; owners: number | null; error?: string }[]
  /** The chain the rendered set was read from — named when more than one chain is served. */
  referenceChainName: string | null
  /** True when the account has code on at least one served chain — owner changes need it. */
  deployed: boolean
  busy: boolean
  error: string | null
  /** What the session's tenant allows; null before load or from an older wallet-api. */
  memberInvites: { enabled: boolean; ttlSeconds: number; fingerprintCheck?: boolean } | null
  /** The admin's invites that are open or waiting for approval, newest first. */
  pendingInvites: PendingInviteRow[]
  /** Why the user is signed out, when there is something to say (G5). Cleared on the next sign-in. */
  notice: 'session-ended' | 'signed-out-everywhere' | 'signed-out-everywhere-unconfirmed' | null
  /** The current step of the current flow, or null: `view` is 'flow' exactly when it is set. */
  flow: ManagementFlow | null
}

interface OwnerRow {
  kind: 'passkey' | 'address'
  /** Stable, human-comparable id derived from the owner bytes (WM-03). */
  fingerprint: string
  /** The owner's canonical on-chain encoding — what owners are matched by (WM-02). */
  ownerBytes: `0x${string}`
  /** Set for kind 'address'. */
  address?: `0x${string}`
  /** The user-set name, when the registry has a row for this owner. */
  name: string | null
  /** The registry row's id — what rename() takes. Null for address owners and rows not in the registry. */
  credentialId: string | null
  /** True for the credential the current session uses (WM-10). */
  isCurrent: boolean
  createdAt: string | null
  transports: string[] | null
  /** Where the passkey is stored, and the device and browser it was added from (PS-1). Null without a row. */
  storage: { provider: string | null; synced: boolean | null } | null
  addedFrom: { device: string | null; browser: string | null } | null
  /** Present when the registry shows it removed but the chain still lists it, or vice-versa. */
  removedAt: string | null
  /**
   * An owner on-chain whose save failed: the wallet holds its deposited key but never bound it,
   * so it cannot sign in yet. saveUnsaved(owner, name) binds it on the chains that list it. Its
   * name is the one typed before the save failed, while the controller still knows it.
   */
  unsaved: boolean
}

interface PendingInviteRow {
  id: string
  label: string                                 // what the tenant's app called the member; display only
  status: 'open' | 'filled'                     // 'filled': the member set up a passkey, awaiting approval
  createdAt: string
  expiresAt: string
  filledAt: string | null
  fingerprint: string | null                    // compare with the member by another channel
  publicKey: { x: `0x${string}`; y: `0x${string}` } | null
  addedFrom: { device: string | null; browser: string | null } | null
  provider: string | null
}
```

The **flow** is where a client renders each step. It is part of the state (`state.flow`), so one
subscription tells a client about every change; the controller has no other way to read it. Every
step carries exactly the data the screen needs — the client compares nothing itself.

Three things are the same in every flow, so a client can render them once:

- **Leaving.** Every step of every flow has `type`, `step` and `dismiss()`. `dismiss()` leaves the
  flow from any step: it cancels a pending addition that is not settled (a cancel, which raises no
  WM-52 alert), stops what the flow waited for, reads the owner set again when the flow changed it,
  and signs out when the flow removed the passkey in use. No step uses `cancel` or `back` for
  leaving, and the controller has no `dismissFlow()`. A client with no view for a flow can still
  offer a working way out.
- **Failing.** The `error` step of every flow is a `FlowError`: `code`, `message` and an optional
  `retry()`.
- **Finishing.** The `done` step of every flow that applies an owner change is a `FlowDone`: `ok`,
  `chains`, `appliedChainIds` and an optional `refusal`, plus the flow's own extras.

`decline()` is not a way of leaving. On a step where the user compares a fingerprint
(`add`/`confirm-fingerprint` from a second device, `invite`/`confirm`), it says that the fingerprint
does not match: the addition is declined as a mismatch, counted, and alertable (WM-52). It stays a
separate action on those steps.

```ts
type FlowError = {
  step: 'error'
  /** KIT_MESSAGE_CODE: the kit wrote `message` for the user, show it as it is. Any other code:
   *  `message` is, or contains, raw text from a service, a network or the browser, and the code is
   *  wallet-api's own, a sponsorship refusal's reason, or the kind of failure ('cancelled',
   *  'rate-limited', 'unavailable', 'network'): the wallet words it itself. */
  code: string
  message: string
  retry?(): void                  // present only where trying again can change the answer
}

type FlowDone = {
  step: 'done'
  ok: boolean
  chains: ChainProgress[]         // one row per network the change was tried on
  appliedChainIds: number[]       // where it is confirmed
  refusal?: SponsorshipRefusal    // when sponsorship refused it on a network
}

/** For a flow that adds a passkey: on-chain, but wallet-api did not save it. */
type FlowSave = { saveFailed?: boolean; retrySave?(): void; retrying?: boolean }
```

`ManagementState.errorCode` and `ChainProgress.code` keep their own rule: present when `error` or
`detail` is, or contains, raw text, and absent when the kit wrote it.

```ts
/** Every member below also has `dismiss(): void`. */
type ManagementFlow =
  // add on this device / from a second device
  | { type: 'add'; step: 'preparing' }
  | { type: 'add'; step: 'claim-code'; claimCode: string; expiresAt: string;      // show on device A
      pairingUrl: string | null }                                                 // render as a QR code (PS-2)
  | { type: 'add'; step: 'confirm-fingerprint'; fingerprint: string;              // compare on both screens
      addedFrom: { device: string | null; browser: string | null } | null;
      name: string; setName(name: string): void; approve(): void;
      decline(): void }                                                           // the fingerprints differ (WM-52)
  | { type: 'add'; step: 'applying'; chains: ChainProgress[] }                     // per-chain progress
  | { type: 'add' } & FlowDone & FlowSave
  | { type: 'add'; step: 'declined' } | { type: 'add'; step: 'expired' }
  | { type: 'add' } & FlowError

  // add an externally-owned account
  | { type: 'address'; step: 'preparing' }
  | { type: 'address'; step: 'input'; value: string; setAddress(v: string): void;
      error: 'invalid-address' | 'not-checksummed' | 'own-wallet' | 'already-owner' | null; continue(): void }
  | { type: 'address'; step: 'confirm'; address: `0x${string}`;                    // full, unabbreviated (WM-25)
      grantNotice: string; acknowledged: boolean;                                 // "full and equal control" (WM-26)
      acknowledge(value: boolean): void; approve(): void;
      back(): void }                                                              // to the input step; leaving is dismiss()
  | { type: 'address'; step: 'applying'; chains: ChainProgress[] }
  | { type: 'address' } & FlowDone
  | { type: 'address' } & FlowError

  // remove
  | { type: 'remove'; step: 'confirm'; owner: OwnerRow; endsThisSession: boolean; approve(): void }
  | { type: 'remove'; step: 'applying'; chains: ChainProgress[] }
  | { type: 'remove'; endedSession: boolean } & FlowDone
  | { type: 'remove' } & FlowError

  // the new device claiming a code
  | { type: 'claim'; step: 'input'; code: string; setCode(v: string): void; submit(): void }
  | { type: 'claim'; step: 'depositing' }
  | { type: 'claim'; step: 'deposited'; fingerprint: string; walletAddress: `0x${string}` | null } // now compare on device A
  | { type: 'claim'; step: 'approved' | 'declined' | 'expired'; walletAddress: `0x${string}` | null }
  | { type: 'claim' } & FlowError                                                  // always with retry()

  // the admin approving a member invite
  | { type: 'invite'; step: 'confirm'; invite: PendingInviteRow; fingerprint: string;
      fingerprintCheck: boolean; warning: string;                                 // INVITE_APPROVAL_WARNING or the tenant's
      approve(): void; decline(): void }                                          // decline: refuses the member's key
  | { type: 'invite'; step: 'preparing' }
  | { type: 'invite'; step: 'applying'; chains: ChainProgress[] }
  | { type: 'invite' } & FlowDone & FlowSave
  | { type: 'invite'; step: 'declined' }
  | { type: 'invite' } & FlowError

  // a member joining from an invite link (needs no session — the token routes)
  | { type: 'join'; step: 'checking' }
  | { type: 'join'; step: 'ready'; start(): void }                                 // call from a user gesture
  | { type: 'join'; step: 'creating' }
  | { type: 'join'; step: 'waiting'; fingerprint: string | null; fingerprintCheck: boolean;
      label: string | null; walletAddress: `0x${string}` | null }
  | { type: 'join'; step: 'approved'; onThisDevice: boolean }
  | { type: 'join'; step: 'declined' } | { type: 'join'; step: 'expired' }
  | { type: 'join' } & FlowError                                                   // retry() unless the answer is final

  // adding owners where they are missing; never removes one
  | { type: 'repair'; step: 'preparing' }
  | { type: 'repair'; step: 'confirm'; plan: RepairPlan; notice: string;
      acknowledged: boolean; acknowledge(value: boolean): void; approve(): void }
  | { type: 'repair'; step: 'applying'; index: number; total: number; owner: OwnerPresence;
      chains: ChainProgress[]; results: RepairResult[] }
  | { type: 'repair'; results: RepairResult[] } & FlowDone   // chains: every owner's rows in turn
  | { type: 'repair' } & FlowError

  // a sponsorship refusal met before any passkey prompt (WM-48, WM-49)
  | { type: 'refused'; step: 'refused'; reason: SponsorshipRefusalReason; message: string;
      ruleResults: SponsorshipRuleResult[] }

interface ChainProgress {
  chainId: number
  chainName: string
  state: 'waiting' | 'checking' | 'skipped' | 'refused' | 'submitted' | 'confirmed' | 'failed'
  detail?: string
  userOpHash?: string
}
```

**Usage — mount it when a `manage` request arrives, render its state:**

```ts
function renderManagement(pending: PendingManage) {
  // walletOrigin is optional: where invite and pairing links point. Defaults to the page's origin.
  const mgmt = createManagementController({ runtimes, config })
  const unsubscribe = mgmt.subscribe(render)
  void mgmt.load()

  function render(state: ManagementState) {
    if (state.view === 'signed-out') return renderSignIn(mgmt)     // mgmt.signIn(), and mgmt.createWallet() for a new user
    if (state.view === 'unreadable') return renderUnreadable(mgmt) // WM-05: say the chain could not be read
    if (state.flow)                  return renderFlow(state.flow)  // the step machine above
    return renderOwnerList(state, mgmt)                            // the set, with rename / add / remove buttons
  }

  // when the user closes the view, resolve the transport request (returns nothing to the dApp)
  onClose(() => { unsubscribe(); pending.close() })
}
```

**Usage — the owner list and its actions:**

```ts
function renderOwnerList(state: ManagementState, mgmt: ManagementController) {
  for (const owner of state.owners) {
    line(owner.name ?? (owner.kind === 'address' ? 'External address' : 'Passkey'),
         owner.fingerprint, owner.isCurrent ? 'this session' : '')
    if (owner.credentialId) button('Rename', () => mgmt.rename(owner.credentialId!, promptName()))
    // the last remaining owner offers no remove button (WM-28)
    button('Remove', () => mgmt.startRemove(owner), { disabled: state.owners.length <= 1 })
  }
  button('Add a passkey on this device', () => mgmt.startAddThisDevice())
  button('Add a passkey on another device', () => mgmt.startAddSecondDevice())
  button('Add an external Ethereum address', () => mgmt.startAddAddress())
}
```

**Usage — the cross-device handoff, entirely from `flow`:**

```ts
function renderFlow(flow: ManagementFlow) {
  if (flow.type === 'add' && flow.step === 'claim-code')
    return show(`Enter this on your other device: ${flow.claimCode}`)   // device A

  if (flow.type === 'add' && flow.step === 'confirm-fingerprint') {     // device A, after B deposited a key
    show(`Approve only if your other device shows: ${flow.fingerprint}`)
    button('They match — add it', flow.approve)                          // raises the passkey prompt
    button('They don’t match',    flow.decline)                          // counted; nothing added (WM-52)
  }

  if (flow.step === 'applying')
    return flow.chains.forEach((c) => line(`${c.chainName}: ${c.state}`)) // per-chain progress (WM-44)

  if (flow.step === 'error') {                                          // one view for every flow
    show(flow.code === KIT_MESSAGE_CODE ? flow.message : myTextFor(flow.code))
    if (flow.retry) button('Try again', flow.retry)
  }

  button('Back', flow.dismiss)                                          // every step, every flow
}
```

Because the fingerprint the client displays comes from `flow.fingerprint` (recomputed by the
controller from the key as received), and the per-chain application is the controller's, the client
gets WM-15/WM-20/WM-29/WM-44 for free — it renders strings and wires buttons.

---

## 6. Sponsorship pre-flight

Realises WK-13…WK-15. The runtime answers whether an operation would be sponsored **before** consent.
The kit returns the machine-readable reason; the client owns the copy (the kit ships none).

```ts
type SponsorshipPreflight =
  | { state: 'not-applicable' }                    // sponsorship off — the user pays, nothing to explain
  | { state: 'sponsored' }
  | { state: 'refused'; reason: SponsorshipRefusalReason; message: string; ruleResults: SponsorshipRuleResult[] }
  | { state: 'unavailable'; message: string }      // an outage — retryable, unlike a refusal

type SponsorshipRefusalReason =
  | 'sponsorship-disabled' | 'no-sponsorship-config' | 'contract-not-allowed'
  | 'function-not-allowed' | 'wallet-management-not-sponsored' | 'cost-exceeds-cap'
  | 'insufficient-balance' | 'tenant-in-deficit' | 'not-your-wallet'
  | 'sender-limit'
```

**Usage — gate the approve button on the answer (no approve, no passkey prompt, when refused):**

```ts
const preflight = await pending.runtime.checkSponsorship(txOf(pending.params))

if (preflight.state === 'refused') {
  showRefusal(myCopyFor(preflight.reason))   // the client's own wording, keyed off the reason
  showOnly('Close')                          // deliberately no approve button (WM-68)
} else {
  showApprove(() => pending.approve())
}
```

**Batches.** `checkSponsorship` also takes the calls of a batch, and a `transaction` request always
carries them (§4), so one call covers both methods:

```ts
const preflight = await pending.runtime.checkSponsorship(pending.calls ?? [])
```

The runtime encodes the calls with the account's own encoder, as the provider will submit them
(WK-14): one call as `execute`, two or more as `executeBatch`. It asks the sponsorship service
once, about that one user operation, and the answer has the same states as for a single
transaction. A batch is sponsored whole or refused whole: when one call is not allowed, the answer
is `refused` for the batch, and the screen offers no approve control.

---

## 7. The React adapter

Realises WK-23. `@appliedblockchain/giano-wallet-kit/react` exposes the same core as hooks — nothing
the core cannot do, only idiomatic for React.

```tsx
import { WalletHostProvider, usePendingRequest, useManagement } from '@appliedblockchain/giano-wallet-kit/react'

function App({ config }: { config: WalletConfig }) {
  return (
    <WalletHostProvider
      config={config}
      walletVersion={packageJson.version}
      screens={['connect', 'transaction', 'sign', 'manage']}   // required: what <Popup> renders
    >
      <Popup />
    </WalletHostProvider>
  )
}

function Popup() {
  const pending = usePendingRequest()               // re-renders on each request
  if (!pending) return <Idle />
  if (pending.kind === 'connect')     return <Connect request={pending} />
  if (pending.kind === 'transaction') return <Review request={pending} />
  if (pending.kind === 'sign')        return <Sign request={pending} />
  if (pending.kind === 'manage')      return <Manage onClose={pending.close} />
}

function Manage({ onClose }: { onClose: () => void }) {
  const { state, actions } = useManagement()         // load() runs on mount
  // render `state.owners`, call `actions.rename(...)`, `actions.startAddSecondDevice()`,
  // drive `state.flow` and leave it with `state.flow.dismiss()`
}
```

`useManagement()` returns `{ state, actions }` — the controller's state, with the flow in it, and its
actions, re-rendered on change. `WalletHostProvider` takes the options of `createWalletHost`
(`screens`, `appPasskeyNames`, `walletOrigin`); it reads `screens` by value, so an array written
inline does not rebuild the host at each render, and it gives its `walletOrigin` to the controller of
`useManagement`. The component tree is the client's; the hook is the whole of the wiring.

---

## 8. End to end: a wallet origin, whole

A complete, framework-free wallet origin — everything a client writes — is the config, the runtimes,
the host, and a render function per request kind:

```ts
import { loadWalletConfig, createWalletRuntimes, createWalletHost } from '@appliedblockchain/giano-wallet-kit'

const config   = await loadWalletConfig()
const runtimes = createWalletRuntimes(config)
const host     = createWalletHost({
  runtimes, config, walletVersion: packageJson.version,
  screens: ['connect', 'transaction', 'sign', 'manage'],
})

host.requests.subscribe((pending) => {
  if (!pending)                       return renderIdle(config.branding)
  if (pending.kind === 'connect')     return renderConnect(pending)
  if (pending.kind === 'transaction') return renderReviewWithPreflight(pending)   // §6
  if (pending.kind === 'sign')        return renderSign(pending)
  if (pending.kind === 'manage')      return renderManagement(pending)            // §5
})

host.start()

// The same three lines, plus a render function, are all wallet-web and wallet-byo share.
// What differs between them is only the render functions — the pixels.
```

Opening the wallet origin directly (not via a dApp popup) mounts the management controller straight
away rather than waiting for a request — the two entry points present the same capabilities (WM-56):

```ts
if (!window.opener) renderManagementStandalone(runtimes, config)  // createManagementController(...).load()
```

---

## 9. Errors

The kit surfaces two error shapes a client handles, both carrying machine-readable codes so a client
keys behaviour off the code, never the prose:

```ts
// Every failed call to wallet-api, from wallet-core: one type to catch.
class WalletApiError extends GianoError {
  readonly code: string | number  // wallet-api's own code, else the HTTP status as text; a JSON-RPC
                                  // number for a refused sponsorship
  readonly status?: number        // the HTTP status, when there was a response
}

// Its subclasses say which API answered. `instanceof WalletApiError` holds for all of them.
class WalletManagementApiError extends WalletApiError {}  // pending additions, binding, removal:
                                                          // 'pending-expired', 'still-an-owner', …
class SponsorshipRefusedError extends WalletApiError {    // the ERC-7677 sponsorship service
  readonly reason: SponsorshipRefusalReason
}

// The injection reports two conditions of its own under the same type, by code:
//   'no-session'        a call that needs a session was made with none; nothing was sent
//   'session-replaced'  the answer was a 401 for a session a sign-in has since replaced: send again

// Not a WalletApiError: wallet-api refused the session in use. The session is gone, and no retry
// brings it back.
class SessionEndedError extends GianoError { readonly code: 4100 }

// From the transport, when a request cannot proceed.
class TransportRpcError extends Error {
  readonly code: number      // EIP-1193: 4001 rejected, 4100 unauthorized, 4900 disconnected, …
}
```

**Usage — distinguish an expired handoff from a network failure (WM-23):**

```ts
// The controller already surfaces this as flow `{ type: 'claim', step: 'error', code, message }`,
// so a client rendering `flow` needs no try/catch. When calling the management API directly:
try {
  await api.completePendingAddition(id, { chainIds })
} catch (e) {
  if (e instanceof WalletManagementApiError && e.code === 'pending-expired') showExpired()
  else showNetworkProblem()
}
```

Refusals, expiries and outcomes are also written to the browser console by the controller (WM D10),
so an integrator debugging a deployment is not dependent on a transient banner.

---

## Related documents

- [`specs/WALLET-SDK-REQUIREMENTS.md`](./WALLET-SDK-REQUIREMENTS.md) — why the kit exists and what it
  must do; every `WK-nn` cited here is defined there
- [`specs/WALLET-MANAGEMENT-REQUIREMENTS.md`](./WALLET-MANAGEMENT-REQUIREMENTS.md) — the `WM-nn` the
  management controller (§5) realises
- [`specs/INTEGRATION.md`](./INTEGRATION.md) — where this surface is documented for tenants (WK-33)
- [`specs/MULTICHAIN_SPECS.md`](./MULTICHAIN_SPECS.md) §6 — the connector (`giano-connector`), the
  wallet side's counterpart
