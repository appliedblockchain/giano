# giano-bundler

Giano's own ERC-4337 submission service, replacing the pinned Pimlico Alto it was a drop-in for.
It is deliberately not a general-purpose bundler: there is no mempool, no bundling and no
peer-to-peer network. Every user operation it accepts is sent at once as its own
`EntryPoint.handleOps([op], executor)` transaction. EntryPoint v0.9 only.

One process serves every chain in its chain document, each with its own executor lanes,
estimator and lookup. Nothing chain-bound is shared between chains, the rule wallet-api keeps too
(MC-50). The only client is wallet-api, which applies policy, audit and rate limits before anything
reaches here, and submits each chain's operations to `<BUNDLER_BASE_URL>/<chainId>`. The bundler is
never exposed to a browser, and must never be reachable from outside the deployment's private
network: see [Access control](#access-control).

## JSON-RPC

The same methods, parameters, result shapes and error codes wallet-api used with Alto, at one
endpoint per chain: `POST /<chainId>`.

- A bare `POST /` is accepted only when exactly one chain is served. Otherwise it gets a 400 asking
  for the chain.
- A chain not in the document gets a 404.
- A chain that is configured but not connected yet gets a 503, which wallet-api treats as "bundler
  unavailable".

| Method | Behaviour |
| --- | --- |
| `eth_chainId`, `eth_supportedEntryPoints` | From configuration and the chain. |
| `eth_estimateUserOperationGas` `[op, entryPoint]` | Simulation-based (below), or fixed limits on a chain with `stateOverride: false`. Always returns all five gas fields as hex. State overrides in the request are refused. A `maxFeePerGas` of 0 is refused unless the chain charges nothing for gas (`chargesNoGas`, below). |
| `eth_sendUserOperation` `[op, entryPoint]` | Checks, simulates against the real EntryPoint, broadcasts, then returns the hash. Refuses a `maxFeePerGas` of 0 on the same rule as estimation, and a `factory` that is not the chain's own (`-32602`, [below](#access-control)). |
| `eth_getUserOperationReceipt` `[hash]` | Alto's receipt shape. `null` while pending. |
| `eth_getUserOperationByHash` `[hash]` | Alto's shape, decoded from the `handleOps` input. `null` while pending, and `null` when the RPC hides the transaction's calldata (input `0x`). |
| `giano_executors` | Not ERC-4337: for wallet-api's chain status (`GET /v1/platform/chains`). The chain's gas price and, for each executor key, its address, balance (read when asked), whether its lane holds a transaction (`busySince`, and `heldSeconds` counted by the bundler's own clock), and its latest and pending nonces, all as hex. Addresses only; a key never leaves the bundler. |

Receipts come from the chain: an operation this process submitted is found by its transaction,
any other by its `UserOperationEvent` in the last `maxBlockRange` blocks. Lookups therefore survive
a restart.

**Per-chain readiness.** A chain becomes ready once its RPC reports the declared chain id and its
EntryPoint has code. Until then it is retried in the background while the other chains serve: one
chain's outage, or a fresh devnet still waiting for its contracts, never holds up the rest.

**Health.**
- `GET /health` lists each chain's status (`ready`, or `connecting` with what it is waiting for)
  and the operations in flight.
- It answers 200 while **any** chain is ready. The container healthcheck uses it, so one chain going
  down never gets the whole process restarted.
- `GET /metrics` serves Prometheus metrics (`giano_bundler_*`), labelled by chain:
  `giano_bundler_chain_ready` and each executor's balance on each chain, among others.
- Neither asks for `BUNDLER_AUTH_TOKEN`: a container probe and a scraper hold no token. Both are
  read-only and show executor addresses and balances, which are public on chain, and never a key.

## Access control

The bundler does not trace validation (ERC-7562, [below](#what-it-does-not-do)), so whoever can
submit an operation can make an executor pay for a `handleOps` that reverts: an account or a
paymaster whose validation depends on the block passes the simulation and fails when mined. The
[revert ban](#how-it-works) limits the repeat, not the first loss, and a caller that rotates
senders is not stopped by it. wallet-api is the only intended caller. Before it relays an
operation it checks the session, binds the sender to the session's wallet, binds the factory, and
applies the gas caps, the allowlists and the sponsorship rules. A caller that reaches the port
directly (another container or pod on the network, a server-side request forgery in a neighbouring
service) skips all of that. Three things stand between such a caller and the executor's balance:

1. **Network isolation: required.** Publish port 4337 to wallet-api only: a security group or
   NetworkPolicy that admits wallet-api's tasks alone, never a load balancer, an ingress or a
   public IP. The process listens on `0.0.0.0` by default (`BUNDLER_HOST`) because it runs in a
   container that wallet-api reaches over the container network. The devnet compose stacks publish
   the port to the host on `127.0.0.1` only.
2. **`BUNDLER_AUTH_TOKEN`: optional, recommended wherever anything but wallet-api shares the
   network.** A shared secret, the same value in wallet-api's `BUNDLER_AUTH_TOKEN`.
   - When set, every request except `GET /health` and `GET /metrics` must carry
     `Authorization: Bearer <token>`. Anything else gets `401 {"error":"unauthorized"}` before the
     path, the method or the body is looked at. The comparison is constant-time.
   - At least 32 characters of printable ASCII without spaces, for example `openssl rand -hex 32`.
     A value that is short, repetitive or a copied placeholder is refused at boot.
   - Refusals are counted in `giano_bundler_unauthorized_requests_total` and logged at most once a
     minute. Neither the token nor the header a caller sent is ever logged or put in a label.
   - To rotate it, set the new value on both services and restart them together. While the two
     differ, wallet-api gets 401 on every call: sends are reported as "outcome unknown" and the
     chain status shows the bundler as not answering.
   - Unset (the default): no token is asked for, as before the variable existed. The bundler logs a
     warning at boot.
3. **The factory allowlist: always on.** `eth_sendUserOperation` refuses (`-32602`) an operation
   whose `factory` is not the chain's own: the entry's `walletApi.factory`, else the registry's for
   the chain. A chain with neither accepts no operation that names a factory. `initCode` runs
   during validation on the executor's gas, so an arbitrary factory is the cheapest way to make
   validation depend on the block. This is wallet-api's `factory-binding` rule, kept here for a
   caller that did not come through wallet-api. Estimation is not restricted: it costs the
   executor nothing, and wallet-api binds no factory there either.

There is no paymaster allowlist here. wallet-api's `allowedPaymasters` is the place for it, and an
empty one means "any", so the bundler cannot tell which paymasters a deployment means to accept.

The token and the allowlist narrow who can reach the executor and with what. They are not a
substitute for validation tracing: a wallet-api session can still submit operations of its own
wallet, and that account's validation is not traced.

## How it works

**Estimation.** The EntryPoint's code is swapped for the eth-infinitism `EntryPointSimulations`
in an `eth_call` state override, so simulation runs against the real EntryPoint's storage and
needs nothing deployed. The bytecode is generated from the pinned
vendored final `@account-abstraction/contracts@0.9.0` (`pnpm generate`; a test fails if it drifts). The SenderCreator
is overridden too, with its immutable caller bound to the canonical v0.9 address.

- Simulations price the operation at 1 wei per gas, so the EntryPoint's `paid` is in gas units and
  execution gas is bounded conservatively after accounting for v0.9's unused-gas penalty threshold.
- `verificationGasLimit` includes a 30,000 gas prefunding allowance, then a 30% margin.
- `callGasLimit` is the measured execution plus 10%. It is re-simulated at that limit to catch calls
  that need more than they use, and raised if they do.
- Paymaster gas limits the caller supplied (Giano's ERC-7677 stub always does) are kept.
- A second simulation runs the call on its own, so an operation that would revert is reported
  during estimation with its reason (`-32521`).
- A final `simulateValidation` at the real price catches an account that cannot pay its prefund
  (AA21) or a paymaster deposit that cannot cover it (AA31).

**Chains that refuse state overrides** (`bundler.stateOverride: false`, for example Silent Data)
cannot simulate. The bundler then sends no `eth_call` with a state override and returns fixed limits:

| Field | Fixed limit | A value the caller sends |
| --- | --- | --- |
| `verificationGasLimit` | 1,000,000 (a passkey validation plus wallet deployment) | kept when higher |
| `callGasLimit` | 300,000; 1,000,000 at a `maxFeePerGas` of 0; 0 for empty call data | kept, at no less than 9,000 |
| `paymasterVerificationGasLimit` | 200,000, with a paymaster | kept when higher |
| `paymasterPostOpGasLimit` | 50,000, with a paymaster | kept |

`preVerificationGas` is computed as below, on both paths. Nothing checks during estimation that
the operation would succeed, so a call that needs more than its limit reverts on chain.

The fixed limits apply to a caller that sends none. Giano's wallet sends its own verification gas
for a passkey, 800,000 (`toGianoSmartAccount`), and viem keeps it over the estimate. A first
passkey operation (wallet deployment plus validation) needs at most about 630,000, even on a chain
without the P-256 precompile (`packages/contracts/test/GianoSmartWallet/FirstOperationGas.t.sol`).
wallet-api's paymaster stub sends 150,000 paymaster verification gas, which viem also keeps; the
paymaster's validation stays under 60,000 (`test/GianoPaymaster/Gas.t.sol`).

The cost depends on whether the chain charges for gas:
- On a chain that charges no gas, at a `maxFeePerGas` of 0, the larger limits cost nothing. The call
  then gets 1,000,000 gas, because nothing could simulate how much it needs.
- On a chain that charges gas, the account or paymaster prefund, and wallet-api's maximum charge,
  cover every limit at `maxFeePerGas`: about 1.5 million gas plus `preVerificationGas`. That is
  about 4 times a simulated ETH transfer. EntryPoint v0.9 charges no unused verification gas.
  When more than 40,000 call gas goes unused, it charges 10% of the unused call gas: a call that
  uses 50,000 of 300,000 costs 25,000 more gas. A wallet that knows its call gas should send it.
  Size the paymaster deposit, the tenant balances and `maxCostPerTxWei` for the fixed limits.

**A fee of 0** is accepted, at estimation and at submission, only where the chain charges nothing
for gas. `chargesNoGas` (`@appliedblockchain/giano-contracts`, also used by wallet-api's
`pm_getPaymasterData`) decides it: the gas price is 0 (the latest block's base fee, where blocks
carry one, and `eth_gasPrice`: a node can still ask for a tip when the base fee is 0), and on an OP
Stack chain the GasPriceOracle's L1 fee is also 0. The executor pays the L1 fee, and only the
operation's gas price repays it.

Leave `stateOverride` at its default (`true`) on every chain whose RPC accepts state overrides.
An explicit setting keeps a real simulation fault visible as an error: the bundler never falls
back to fixed limits on its own.

**preVerificationGas** is the calldata-and-overhead formula Alto used (21 000 + 18 300 per
operation + calldata), plus 10%. During estimation it sizes the signature and paymaster data
generously, as Alto did, because a real WebAuthn signature is longer than the stub. On an
OP-stack chain (auto-detected from the GasPriceOracle predeploy) it adds the L1 data fee, converted
to L2 gas at the operation's price, plus 25%.

**Submission** runs these checks before anything is sent:

- `preVerificationGas` covers the exact recomputation for the real signature. On an OP-stack chain
  it must also cover 80% of the L1 data fee measured now: the estimate added 25% to the same
  figure, and the fee moves in between.
- `maxFeePerGas` is at least the current base fee. On a chain without a base fee,
  `maxPriorityFeePerGas` equals `maxFeePerGas`: the legacy transaction pays `maxFeePerGas`, and the
  EntryPoint reimburses that in full only when the two are equal.
- `maxPriorityFeePerGas` is at least `BUNDLER_MIN_PRIORITY_FEE_PERCENT` of the chain's current tip
  (`eth_maxPriorityFeePerGas`; the gas price on a legacy chain). An operation tipped far below the
  market would sit unmined until the executor pays to cancel it. Where blocks carry a base fee,
  `maxFeePerGas` must also leave that much tip above the current base fee, since the tip is capped
  at `maxFeePerGas - baseFee`.
- No entity of the operation (sender, factory, paymaster) is banned (`-32504`, below). This is
  checked again once the operation has a lane and again after its simulation, since another
  operation that shares its factory or paymaster can be banned while it waits.
- `eth_estimateGas` of `handleOps` from the executor passes against `latest`. That is the real
  EntryPoint and the real state, so a transaction that would revert is never sent. Failures map to
  Alto's codes: `-32500` validation, `-32501` paymaster, `-32503` time range, `-32507` signature,
  `-32602` nonce.

The transaction is priced at the operation's own `maxFeePerGas` and `maxPriorityFeePerGas`. The
EntryPoint then reimburses the executor at exactly the price it paid, with `preVerificationGas`
covering the gas it does not meter. The integration test asserts that the executor is never out
of pocket.

**Executor lanes.** Each executor key holds at most one transaction in flight, so its nonce never
has a gap. Several keys (comma-separated) give several parallel lanes, and operations wait for a
free lane. A transaction unmined after `BUNDLER_RESUBMIT_TIMEOUT_SECONDS` is re-simulated and sent
again at the same fees, up to `BUNDLER_MAX_REPLACEMENTS` times, which also recovers one the node
dropped. It is never re-priced: the operation's own fees are all the EntryPoint reimburses, and a
node accepts a replacement only at a higher price. After that, or as soon as it stops validating,
the nonce is cancelled with a zero-value self-transfer priced at the market, and the operation is
reported dropped. If the original is mined first instead, its receipt is still found.

**Revert ban.** A `handleOps` that passed simulation and was mined reverted cost the executor its
gas. The bundler replays it on the state its block left, and bans the entity its FailedOp reason
names for 24 hours: AA1x the factory, AA3x the paymaster, otherwise the sender. A nonce race (AA25)
and the bundler's own faults ban nobody, and neither does a paymaster listed as trusted (the chain's
`sponsorshipPaymaster` and `bundler.trustedPaymasters`) or the deployment's own factory
(`walletApi.factory`, else the registry's for the chain), which is also the only factory an
operation may name ([Access control](#access-control)). EntryPoint v0.9 ignores the `initCode` of
a sender that already has code, so an account someone else created first reverts nothing. When the
node cannot run the replay (it has not seen the block, or no longer holds its state), it is tried
three times and then nobody is banned: a node error says nothing about the operation. Bans live in
the process's memory.

**Ordering.** The next nonce of an operation still in flight (same sender and key) is accepted and
held until its predecessor lands. A second operation with the same sender and nonce is refused, as
Alto did. A resubmission of an operation it already has returns the same hash.

## What it does not do

- **No ERC-7562 validation tracing** (Alto's `--safe-mode`). That tracing protects a shared
  mempool from operations that pass simulation and fail on chain. Here each operation is simulated
  against the real EntryPoint immediately before its own transaction, so the RPC needs
  `eth_call` state overrides (unless the chain sets `stateOverride: false`) but never `debug_traceCall`. One consequence: nothing in Giano's own
  stack checks that account and paymaster validation stays ERC-7562-compliant, which is what a
  public bundler would require. The other: an operation whose validation reads the block (its
  number, its timestamp, another account's storage) can pass the simulation and revert when mined,
  at the executor's cost. That is why this is a private bundler: who may submit is decided by
  [access control](#access-control), not by tracing. Tracing stays a non-goal.
- **No stake checks or ERC-7562 reputation scoring** beyond the revert ban above, and no bundling
  of several operations into one transaction.
- **No utility key.** Nothing is deployed at boot and executors are not refilled automatically:
  fund them, and watch `giano_bundler_executor_balance_wei`.
- **One replica per executor key.** Lanes, one per key per chain, are tracked in memory. ECS (no ALB, 0%/100%) and the Helm
  chart (`Recreate`) stop the old task before starting the new one.

## Configuration

**Chains: `GIANO_CHAINS`** is the backend chain document, defined in `packages/contracts/chains.ts`.
It is the **same value wallet-api reads** (and paymaster-admin, as `GIANO_DEPLOYMENTS`), usually
from the same secret, so the services cannot disagree about a chain. Fields more than one service
reads sit at the top of each entry, and each service's own settings sit in its section. Each
service validates its own section strictly and accepts the others' as-is. One exception:
wallet-api also reads `bundler.chainType` (unless `bundler.enabled` is false) for its gasless
check, so changing it changes wallet-api's fee-0 sponsorship decision too. With `auto`, each
service checks the chain through its own RPC (wallet-api through `rpcUrl`, the bundler through
`bundler.rpcUrl` when set); set `chainType` explicitly when the two URLs differ.

```jsonc
[
  {
    "chainId": 84532,
    "name": "Base Sepolia",
    "rpcUrl": "https://…",                 // shared
    "entryPoint": "0x…",                   // shared; optional, registry default
    "sponsorshipPaymaster": "0x…",         // shared (wallet-api, paymaster-admin)
    "walletApi": { "factory": "0x…", "policy": { … }, "bundlerUrl": "…" },
    "bundler": {
      "enabled": true,                     // false: this bundler skips the chain
      "rpcUrl": "https://…",               // optional override for submission and simulation
      "chainType": "auto",                 // auto | default | op-stack
      "maxBlockRange": 2000,               // receipt lookback
      "stateOverride": true,               // false: the RPC refuses eth_call state overrides; fixed limits
      "trustedPaymasters": []              // the deployment's other paymasters, never banned (sponsorshipPaymaster always is trusted)
    },
    // walletApi.factory above (else the registry's for the chain) is also the only factory this
    // bundler lets an operation name: keep it in the document the bundler reads.
    "paymasterAdmin": { "walletRpcUrl": "…", "refreshSeconds": 15 }
  }
]
```

Executor keys are deliberately **not** in the document. It reaches wallet-api, which must never
hold the keys that fund submission.

| Variable | Default | |
| --- | --- | --- |
| `GIANO_CHAINS` | — | Required. Every RPC must support `eth_call` state overrides, unless its chain sets `bundler.stateOverride: false`. |
| `BUNDLER_EXECUTOR_PRIVATE_KEYS` | — | Required. Comma-separated; one lane per key on every chain (nonces are per chain). Fund each key on each chain. |
| `BUNDLER_PORT` / `BUNDLER_HOST` | `4337` / `0.0.0.0` | All interfaces, for a container wallet-api reaches over the container network. Never publish the port beyond wallet-api ([Access control](#access-control)). |
| `BUNDLER_AUTH_TOKEN` | — | Optional. When set, every JSON-RPC request must carry it as `Authorization: Bearer <token>`; `GET /health` and `GET /metrics` stay open. At least 32 characters, printable ASCII, no spaces. Set the same value in wallet-api's `BUNDLER_AUTH_TOKEN`. Unset or empty: no token is asked for. |
| `BUNDLER_RESUBMIT_TIMEOUT_SECONDS` | `30` | How long a transaction may sit unmined before it is sent again or cancelled. |
| `BUNDLER_MAX_REPLACEMENTS` | `3` | How many times an unmined transaction is sent again, at the same fees, before its nonce is cancelled. |
| `BUNDLER_MIN_PRIORITY_FEE_PERCENT` | `50` | The least `maxPriorityFeePerGas` accepted, in percent (0 to 100) of the chain's current tip, or of its gas price on a legacy chain. `0` turns the check off. |
| `BUNDLER_POLL_INTERVAL_MS` | `1000` | |
| `BUNDLER_LOG_LEVEL` | `info` | |
| `GIANO_DEV_MODE` | `false` | Must be `true` to start with a well-known Anvil key (any of Hardhat's 20 default accounts of the public test mnemonic, which include Anvil's 10). |

The single-chain variables `GIANO_CHAINS` replaced are refused at boot, so a stale deployment
fails loudly rather than half-configured:
- `BUNDLER_RPC_URL`, `BUNDLER_ENTRYPOINT`, `BUNDLER_CHAIN_TYPE` and `BUNDLER_MAX_BLOCK_RANGE`;
- every `ALTO_*` variable.

## Development

```sh
pnpm -F @appliedblockchain/giano-bundler test       # unit + anvil integration (needs `anvil` on PATH)
pnpm -F @appliedblockchain/giano-bundler typecheck
pnpm -F @appliedblockchain/giano-bundler generate   # regenerate src/generated/simulations.ts
docker build -f services/bundler/Dockerfile -t ghcr.io/appliedblockchain/giano-bundler .
```

The integration suite starts its own anvil. It installs the EntryPoint the way the e2e devnet
does, deploys a SimpleAccount factory and a VerifyingPaymaster, and drives the JSON-RPC surface as
wallet-api does. It covers deployment by the first operation, sponsorship, rejections,
idempotency, lookups after a restart, and re-sending and cancellation with automine off. The e2e
suite exercises the real path: GianoSmartWallet, WebAuthn and the production paymaster.

See [v0.9 upgrade and chain support](../../docs/ENTRYPOINT-V09-UPGRADE.md) for compatibility and migration requirements.
