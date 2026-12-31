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

**Usage — load the stock `/config.json` shape** (convenience helper; the multi-chain list and the
single-chain shorthand are both accepted, and supplying both is a fatal error):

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
const descriptions = await pending.runtime.describeCalls(pending.calls ?? [])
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
`giano_reviewPendingMembers` (with the option `pendingMembers`) and `giano_inviteMember` methods — and exposes the pending
request as **subscribable state**. The host awaits the user's decision; the client renders the
request and calls `approve()` / `reject()`. A rejection becomes EIP-1193 `4001`; the client writes no
transport code.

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

interface PendingRequest {
  /** 'manage' opens the management view; 'invite' is giano_inviteMember, params `{ label }`;
   *  'account-mismatch' asks about an account the application did not expect; 'pending-members'
   *  shows the members waiting for approval; the others gate a ceremony. */
  kind: 'connect' | 'transaction' | 'sign' | 'manage' | 'invite' | 'account-mismatch'
    | 'pending-members'
  method: string
  /** The request's parameters, as the application sent them. */
  params: unknown
  /** For 'transaction', and the 'sign' of an eth_signUserOperation: the calls the request makes,
   *  in order — see "Batches" below. */
  calls?: readonly RequestCall[]
  /** For the 'sign' of an eth_signUserOperation: what it can cost and who pays — see "User
   *  operations to sign" below. */
  operation?: RequestOperation
  dappOrigin: string
  chainId: number
  chainName: string           // every consent screen names the chain
  runtime: WalletRuntime
  /** For 'connect' only: what approving signs in with, and the alternative the screen may offer. */
  connect?: ConnectOffer
  approve(): void
  /** For a 'connect' whose offer has an alternative: approves with that choice instead. */
  approveAlternative?(): void
  reject(): void
  /** Answers EIP-1193 4100 (the wallet session ended), not 4001 (the user refused). */
  sessionEnded(): void
}

type ConnectOffer =
  | { primary: 'session' }
  | { primary: 'held-passkey'; alternative: 'new-wallet' }
  | { primary: 'default'; alternative: 'held-passkey' }

/** One call, normalised. `to` is absent only for an eth_sendTransaction that creates a contract. */
type RequestCall = { to?: `0x${string}`; value: `0x${string}`; data: `0x${string}` }

/** The network fee a user operation to sign can cost, from the fields the signature covers. */
type RequestOperation = {
  maxCostWei: bigint                 // (the gas limits added up) × maxFeePerGas
  payer: 'account' | 'paymaster'
  paymaster?: `0x${string}`          // who pays, when payer is 'paymaster'
  factory?: `0x${string}`            // set when the operation deploys the account
}
```

**Usage — a vanilla wallet origin's whole request loop:**

```ts
const host = createWalletHost({ runtimes, config, walletVersion: '1.0.0' })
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
it is about. A `manage` request resolves — `pending.approve()` — when the user closes the management
view, which is what returns nothing to the calling application (WM-40).

**User operations to sign (`eth_signUserOperation`).** The signature goes back to the application,
and whoever bundles a signed operation is paid its fee. So the `sign` request of a user operation
carries `calls` (decoded from its callData) and `operation`, and a screen MUST show both: the
calls, and "up to `maxCostWei`, paid from your account" or "paid by `paymaster`". The host refuses
the request before consent, and the provider refuses it again when it signs:

- `-32602` when a gas or fee field is not a non-negative quantity, or `paymaster` / `factory` is
  not an address;
- `-32602` when the account pays and `maxFeePerGas` is more than 10 times the wallet's own current
  fee estimate for the chain (a fee up to 1 gwei is never refused for this), or the gas limits add
  up to more than 2 blocks of the chain;
- `-32603` when the account pays and the chain's fee or block cannot be read: the check is never
  skipped.

An operation a paymaster pays for is not bounded: the fee is the paymaster's to accept. The bounds
do not make the fee small, only a network fee rather than an arbitrary one; the amount on the
screen is what the user judges.

**Preparing user operations (`eth_prepareUserOperation`).** Preparing needs a connection and no
consent, and each call makes the sponsorship service sign an authorisation and hold a reservation
(one sender may hold 16, each for 300 s). The host therefore serves at most 8 of them per origin
and account in any 5 minutes, counted in the wallet origin's storage so that reopening the popup
does not reset it, and answers the next with `-32005` (`data.reason: "prepare-limit"`,
`data.retryAfterMs`). An honest raw flow prepares once per operation it then asks the user to sign.

**Typed data (`eth_signTypedData_v4`).** The host refuses with `-32602`, before consent, typed data
that `describeTypedData` cannot show as what the signature covers (unparseable, no declared primary
type, a value its declared type cannot encode as shown). Typed data sent as an object is accepted
like a JSON string, BigInts included.

**Batches (`wallet_sendCalls`, EIP-5792).** An application can ask for several calls as one atomic
batch. The host treats the request as a `transaction` consent, exactly like `eth_sendTransaction`:
it needs the origin's connection grant, it restores a lost account without a prompt (WK-12), and it
refuses a batch in which any call targets the account itself with calldata, before consent and
again after it.

A `transaction` request carries `calls` for both methods: one entry for `eth_sendTransaction`,
every call of the batch for `wallet_sendCalls`. A view therefore renders one shape, and a single
transaction is a batch of one. `params` stays as the application sent it.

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

**Account selection.** With the option `accountSelection`, a `connect` request carries
`connect.selection`: the account signed in (address and registry row), whether the application expects
another one, and the action to lead with. With a session it also has `approveNewAccount`. The host reads
the application's `loginHint` and `prompt` from the `eth_requestAccounts` params, ignores invalid values,
and never passes them to the provider. When the account a connect gives is not the `loginHint`, the host
publishes an `account-mismatch` request before it records a grant or answers, and relays no
`accountsChanged` meanwhile. The option is off by default, because a client that does not render that
request would leave the connect waiting.

**Sign-out handle.** The host answers `giano_getSignOutHandle` with the session's sign-out handle, or null
when there is none, with no screen. When wallet-api could not answer it fails with `-32603`, so that the
connector asks again later. It needs the origin's connection grant. The handle can end that one session
(`POST /v1/sessions/revoke`) and do nothing else; the connector uses it for `signOut()`.

**A session wallet-api refuses.** Before a `connect` request, the host checks a stored session with
wallet-api, with or without `accountSelection`. A refused one, as an application's `signOut()` leaves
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
`eth_prepareUserOperation` and `eth_sendSignedUserOperation`. That `4100` carries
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
  readonly state: ManagementState
  readonly flow: ManagementFlow | null           // act within the active flow
  subscribe(listener: (state: ManagementState) => void): () => void
  load(): Promise<void>

  // ── sign-in (WM-57) ──
  signIn(): Promise<void>                       // discoverable: a passkey this device already holds
  createWallet(): Promise<void>                 // a new passkey and wallet: signIn() cannot create one
  signInWithExistingPasskey(): Promise<void>    // deprecated: the same as signIn()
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

  dismissFlow(): void                           // leave the active flow; reloads when it changed the set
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

The **flow** is where a client renders each step. Every step carries exactly the data the screen
needs — the client compares nothing itself. Every flow but `refused` also has an
`{ step: 'error'; message: string; code?: string }` step (`claim` and `join` always have the `code`, and
add a `retry`). The optional `code` is present when `message` is, or contains, raw text from a service,
a network or the browser, so a wallet can show its own text instead; `ManagementState.errorCode` and
`ChainProgress.code` do the same for `error` and `detail`. Each
`done` step carries `appliedChainIds: number[]` and, when a chain refused sponsorship,
`refusal?: SponsorshipRefusal`:

```ts
type ManagementFlow =
  // add on this device / from a second device
  | { type: 'add'; step: 'preparing' }
  | { type: 'add'; step: 'claim-code'; claimCode: string; expiresAt: string;      // show on device A
      pairingUrl: string | null; cancel(): void }                                 // pairingUrl: render as a QR code (PS-2)
  | { type: 'add'; step: 'confirm-fingerprint'; fingerprint: string;              // compare on both screens
      addedFrom: { device: string | null; browser: string | null } | null;
      name: string; setName(name: string): void; approve(): void; decline(): void }
  | { type: 'add'; step: 'applying'; chains: ChainProgress[] }                     // per-chain progress
  | { type: 'add'; step: 'done'; ok: boolean; chains: ChainProgress[];
      saveFailed?: boolean; retrySave?(): void; retrying?: boolean }              // on-chain, but wallet-api did not save it
  | { type: 'add'; step: 'declined' } | { type: 'add'; step: 'expired' }

  // add an externally-owned account
  | { type: 'address'; step: 'preparing' }
  | { type: 'address'; step: 'input'; value: string; setAddress(v: string): void;
      error: 'invalid-address' | 'not-checksummed' | 'own-wallet' | 'already-owner' | null; continue(): void }
  | { type: 'address'; step: 'confirm'; address: `0x${string}`;                    // full, unabbreviated (WM-25)
      grantNotice: string; acknowledged: boolean;                                 // "full and equal control" (WM-26)
      acknowledge(value: boolean): void; approve(): void; back(): void }
  | { type: 'address'; step: 'applying'; chains: ChainProgress[] }
  | { type: 'address'; step: 'done'; ok: boolean; chains: ChainProgress[] }

  // remove
  | { type: 'remove'; step: 'confirm'; owner: OwnerRow; endsThisSession: boolean; approve(): void; cancel(): void }
  | { type: 'remove'; step: 'applying'; chains: ChainProgress[] }
  | { type: 'remove'; step: 'done'; ok: boolean; endedSession: boolean; chains: ChainProgress[] }

  // the new device claiming a code
  | { type: 'claim'; step: 'input'; code: string; setCode(v: string): void; submit(): void }
  | { type: 'claim'; step: 'depositing' }
  | { type: 'claim'; step: 'deposited'; fingerprint: string; walletAddress: `0x${string}` | null } // now compare on device A

  // the admin approving a member invite
  | { type: 'invite'; step: 'confirm'; invite: PendingInviteRow; fingerprint: string;
      warning: string; approve(): void; decline(): void; back(): void }           // warning: INVITE_APPROVAL_WARNING or the tenant's
  | { type: 'invite'; step: 'preparing' }
  | { type: 'invite'; step: 'applying'; chains: ChainProgress[] }
  | { type: 'invite'; step: 'done'; ok: boolean; chains: ChainProgress[];
      saveFailed?: boolean; retrySave?(): void; retrying?: boolean }
  | { type: 'invite'; step: 'declined' }

  // a member joining from an invite link (needs no session — the token routes)
  | { type: 'join'; step: 'checking' }
  | { type: 'join'; step: 'ready'; start(): void }                                 // call from a user gesture
  | { type: 'join'; step: 'creating' }
  | { type: 'join'; step: 'waiting'; fingerprint: string | null; label: string | null; walletAddress: `0x${string}` | null }
  | { type: 'join'; step: 'approved'; onThisDevice: boolean }
  | { type: 'join'; step: 'declined' } | { type: 'join'; step: 'expired' }

  // a sponsorship refusal met before any passkey prompt (WM-48, WM-49)
  | { type: 'refused'; reason: SponsorshipRefusalReason; message: string;
      ruleResults: SponsorshipRuleResult[]; back(): void }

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
function renderManagement(pending: PendingRequest) {
  const mgmt = createManagementController({ runtimes, config })
  const unsubscribe = mgmt.subscribe(render)
  void mgmt.load()

  function render(state: ManagementState) {
    if (state.view === 'signed-out') return renderSignIn(mgmt)     // mgmt.signIn(), and mgmt.createWallet() for a new user
    if (state.view === 'unreadable') return renderUnreadable(mgmt) // WM-05: say the chain could not be read
    if (mgmt.flow)                   return renderFlow(mgmt.flow)   // the step machine above
    return renderOwnerList(state, mgmt)                            // the set, with rename / add / remove buttons
  }

  // when the user closes the view, resolve the transport request (returns nothing to the dApp)
  onClose(() => { unsubscribe(); pending.approve() })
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
    <WalletHostProvider config={config} walletVersion="1.0.0">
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
  if (pending.kind === 'manage')      return <Manage onClose={pending.approve} />
}

function Manage({ onClose }: { onClose: () => void }) {
  const { state, flow, actions } = useManagement()   // load() runs on mount
  // render `state.owners`, call `actions.rename(...)`, `actions.startAddSecondDevice()`, drive `flow`
}
```

`useManagement()` returns `{ state, flow, actions }` — the controller's state and actions, re-rendered
on change. The component tree is the client's; the hook is the whole of the wiring.

---

## 8. End to end: a wallet origin, whole

A complete, framework-free wallet origin — everything a client writes — is the config, the runtimes,
the host, and a render function per request kind:

```ts
import { loadWalletConfig, createWalletRuntimes, createWalletHost } from '@appliedblockchain/giano-wallet-kit'

const config   = await loadWalletConfig()
const runtimes = createWalletRuntimes(config)
const host     = createWalletHost({ runtimes, config, walletVersion: '1.0.0' })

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
// From the wallet-management API (pending additions, binding, removal).
class WalletManagementApiError extends Error {
  readonly code: string      // e.g. 'pending-expired', 'still-an-owner', 'not-an-owner-on-chain'
  readonly status: number
}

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
