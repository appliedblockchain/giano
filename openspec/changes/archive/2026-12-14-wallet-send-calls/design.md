# Design

## Context

Most of the path a batch needs already exists:

- **Account:** `GianoSmartWallet.executeBatch` executes every call or reverts them all.
- **Encoding:** `encodeCalls` already encodes one call as `execute` and two or more as `executeBatch` (`packages/wallet-core/src/account/toGianoSmartAccount.ts:195-213`). `submitUserOperation` takes a list of calls (`packages/wallet-core/src/provider.ts:400`).
- **Sponsorship:** `decodeInnerCalls` reads every call of an `executeBatch`, and one call that no rule allows refuses the whole operation (`services/wallet-api/src/services/sponsorship-rules.ts:183-216, 463-502`). The relay policy decodes batches the same way (`services/wallet-api/src/services/userop-policy.ts:94-112`). The paymaster signs the hash of the whole `callData` and never sees individual calls, so partial sponsorship cannot happen.
- **Self-call check:** it already reads lists of calls (`packages/wallet-kit/src/self-calls.ts`).

What handles one call only:

- the connector's routing (`packages/connector/src/thin/create-giano-wallet-provider.ts:73-88`);
- the host's consent methods (`packages/wallet-kit/src/host.ts:25-32`);
- wallet-core's `eth_sendTransaction` (`provider.ts:916-934`);
- the runtime's pre-flight (`packages/wallet-kit/src/runtimes.ts:398-404`);
- `describeTransaction`;
- `ReviewTransaction.tsx`;
- the BYO views.

The requirements are in `specs/wallet-call-batches/spec.md` and `specs/wallet-transaction-review/spec.md`.

## Goals / Non-Goals

**Goals:**
- One batch: one consent screen, one passkey prompt, one user operation.
- Standard EIP-5792 2.0.0 behaviour, so viem's `sendCalls` and `waitForCallsStatus` work unchanged.
- No new server state, no wallet-api or contract change.

**Non-Goals:**
- Making the `eth_signUserOperation` consent readable. It is a separate improvement for applications that build operations themselves.
- Batches across chains. A provider is bound to one chain (MC-01).

## Decisions

### D1. The batch id is the user operation hash

`wallet_sendCalls` answers `{ id: userOpHash }`.

- `wallet_getCallsStatus` can then be answered from the existing public `GET /v1/userops/:hash/receipt` route, which the connector already polls for `waitForUserOperationReceipt`.
- No mapping is stored, and status survives page reloads.

Alternatives rejected:
- An opaque id with a status store in wallet-api: a new table and a new route, for no gain while ids are ours.
- Accepting application-chosen ids (EIP-5792 lets a wallet support them): each one needs that store and a duplicate check (5720). Refused for now with -32602, a follow-up if an application needs it.

### D2. Status mapping, and why the operation's success decides

The receipt route returns the bundler's `eth_getUserOperationReceipt`:
- no receipt → 100;
- `success: true` → 200;
- `success: false` → 500.

A reverted operation sits inside a bundle transaction that itself succeeded, so `receipt.status` from the bundle transaction would report a reverted batch as confirmed. The single entry in `receipts` is built from the bundle receipt (`transactionHash`, `blockHash`, `blockNumber`, `gasUsed`), with the operation's own `logs` and a status of `0x1` or `0x0` taken from `success`.

The receipt route answers `null` both for "not yet" and for a hash this deployment never relayed. So an unknown id reports 100, never 5730. An application that polls a wrong id waits until its own timeout (viem's `waitForCallsStatus` has one). We accept that: the id always comes from our own `wallet_sendCalls`, and distinguishing the two cases would need the status store D1 avoids.

### D3. The request is checked in the host, before consent, and again in wallet-core

The host checks the request before raising consent, so a user is never shown an approve control for a request that would fail. wallet-core re-checks it, because a BYO wallet origin can call the provider directly:
- shape and `version: "2.0.0"`;
- chain (5710);
- `from` (4100);
- no call (-32602), too many calls (5740);
- missing `to` (-32602);
- `id` (-32602);
- required capabilities (5700).

The error codes are EIP-5792's.

- **Batch limit:** 10 calls, a constant in wallet-kit and wallet-core. It keeps the review screen readable, and keeps the operation under the relay's default `maxCallGas` (5,000,000) for ordinary token and escrow calls. Raising it later is not a breaking change.
- **`atomicRequired`:** both values are accepted. Every batch is atomic, which satisfies either.
- **Capabilities:**
  - `paymasterService` (ERC-7677) is refused when required and ignored when optional. Sponsorship is the tenant's decision through its rules; letting an application name a paymaster would bypass that.
  - Any other unknown capability follows the same rule.

### D4. A batch is a "transaction" consent, carrying its calls

`PendingRequest.kind` stays `"transaction"` for both methods. The request carries a normalised `calls: { to, value, data }[]`: one entry for `eth_sendTransaction`, every call for `wallet_sendCalls`. The views therefore render one shape, and a single transaction is simply a batch of one.

The alternative, a new `"batch"` kind, would duplicate the grant, sponsorship and session-ended handling that hangs off `"transaction"` in wallet-web and in BYO origins. The single-call screen stays visually as it is today: numbering appears only for two or more calls.

### D5. The self-call check reads `wallet_sendCalls`

`wallet_sendCalls` joins `OPERATION_METHODS`. Its calls are read with the same `viemCalls` reader that `eth_prepareUserOperation` uses (`params[0].calls`). An unreadable request is refused, as today.

### D6. The runtime gains batch forms of describe and pre-flight

- `describeCalls(calls)`: resolves the mapping set once (the existing per-runtime cache), then describes each call with the same code as `describeTransaction`. `describeTransaction(tx)` stays as it is for compatibility, as a batch of one.
- `checkSponsorship`: accepts `TransactionRequest | TransactionRequest[]` and passes every call to `account.encodeCalls`. The pre-flight therefore asks about byte-identical callData (WK-14).

Both stay "never reject".

### D7. wallet-core reuses `submitUserOperation`

`wallet_sendCalls` maps the request's calls to viem `Call`s (`value` hex to bigint, missing `data` to `0x`) and calls the same `submitUserOperation` as `eth_sendTransaction`. Fee resolution, the single prepare, the paymaster hooks and the one signature all stay as they are. One prompt per batch follows from one signature per operation.

### D8. The connector answers capabilities and status locally

- `wallet_getCapabilities([address, chainIds?])` is a constant answer, keyed by the provider's hex chain id. It is filtered by `chainIds` when given, and works without a session.
- `wallet_getCallsStatus([id])` makes one fetch to the receipt route (it does not poll) and applies D2.
- `wallet_showCallsStatus` → 4200.
- The wagmi connector's `withCapabilities` path reports the same capabilities.

The embedded and node entry points route through the same provider, so they need no separate change. This is confirmed in the tasks.

## Risks / Trade-offs

- **[A reverted batch still costs gas, which the tenant pays when sponsored]** → The same is true of single calls today. Simulating before approval is a follow-up. The batch limit bounds the size of a reverted operation.
- **[`maxCostPerTxWei` caps the whole operation]** → A tenant whose batches exceed it sees the pre-flight refusal, which names the cost cap. This is documented in INTEGRATION.md as a setting to review when adopting batches.
- **[Calls to contracts deployed at run time are unknown to descriptions]** → The batch shows the "cannot explain" warning for that call, as a single call would today. Per-address description aliases are the planned follow-up (PS-5 report, option 1). Sponsorship for those contracts already works through rules at predicted addresses (PS-4).
- **[Applications that send `paymasterService` as required are refused with 5700]** → Correct by EIP-5792. Documented, so integrators drop it or mark it optional.
- **[Unknown ids report pending forever]** → See D2. Only reachable with an id we did not issue.
- **[`eth_sendTransaction` keeps returning a user operation hash]** → Unchanged here. The integration guide points batch users at `wallet_getCallsStatus`, which hides the difference.

## Migration Plan

The change is additive and ships with the next minor of `giano-connector`, `giano-wallet-core` and `giano-wallet-kit`.

- **Version skew:** a dApp on the new connector, talking to a wallet origin on the old kit, gets "method not supported" from the old host for `wallet_sendCalls`, because it falls through to the provider and is unknown there. That is EIP-5792's signal for "no batch support", which viem's `experimental_fallback` understands.
- **Rollback:** pin the previous packages. There is no data to migrate.
