# @appliedblockchain/giano-paymaster-sdk

## 9.9.0

### Patch Changes

- @appliedblockchain/giano-contracts@9.9.0

## 9.8.0

### Patch Changes

- @appliedblockchain/giano-contracts@9.8.0

## 9.7.0

### Patch Changes

- Updated dependencies [d9c427c]
- Updated dependencies [82b41aa]
  - @appliedblockchain/giano-contracts@9.7.0

## 9.6.0

### Patch Changes

- Updated dependencies [d9943ae]
  - @appliedblockchain/giano-contracts@9.6.0

## 9.5.0

### Patch Changes

- @appliedblockchain/giano-contracts@9.5.0

## 9.4.1

### Patch Changes

- Updated dependencies [39e5ac7]
  - @appliedblockchain/giano-contracts@9.4.1

## 9.4.0

### Patch Changes

- Updated dependencies [d3bdf66]
- Updated dependencies [f76d72b]
  - @appliedblockchain/giano-contracts@9.4.0

## 9.3.0

### Patch Changes

- Updated dependencies [f1ba72d]
  - @appliedblockchain/giano-contracts@9.3.0

## 9.2.0

### Patch Changes

- @appliedblockchain/giano-contracts@9.2.0

## 9.1.0

### Minor Changes

- 6a0e392: `GianoPaymasterClient` and `GianoTimelockClient` take an optional `writeGasLimit`: writes use that gas limit and are not simulated. For Silent Data, where role-gated simulations fail.

### Patch Changes

- @appliedblockchain/giano-contracts@9.1.0

## 9.0.1

### Patch Changes

- @appliedblockchain/giano-contracts@9.0.1

## 9.0.0

### Patch Changes

- Updated dependencies [853eabc]
  - @appliedblockchain/giano-contracts@9.0.0

## 8.0.0

### Patch Changes

- Updated dependencies [1b78bc5]
- Updated dependencies [11c7239]
  - @appliedblockchain/giano-contracts@8.0.0

## 7.2.2

### Patch Changes

- Updated dependencies [edf86f9]
  - @appliedblockchain/giano-contracts@7.2.2

## 7.2.1

### Patch Changes

- Updated dependencies [63aedfe]
- Updated dependencies [63aedfe]
  - @appliedblockchain/giano-contracts@7.2.1

## 7.2.0

### Minor Changes

- 9191197: Reading a proxy's implementation from its `Upgraded` logs, on an RPC that refuses `eth_getStorageAt`, is now bounded by the proxy's deployment block and keeps its progress after a failed request (H6).

  Contracts: the deploy CLI records the deployment block of each contract it deploys (`blockNumber` in `deployments/<chainId>.json`). The registry gains an optional `sponsorshipPaymasterDeployBlock`, and the deploy tooling and giano-doctor start the log search there. When an `eth_getLogs` request fails, `proxyImplementationWithSource` keeps the blocks already searched, and the next read through the same client continues below them. A search that stops at `maxChunks` throws the new `UpgradedLogWalkLimitError`; `isUpgradedLogWalkLimitError` tells it from a failed request. giano-doctor uses `proxyImplementationWithSource`, and no longer reports an empty implementation slot that it did not read.

  Contracts: the new `waitForReceipt` waits for a transaction receipt as viem's `waitForTransactionReceipt` does. When the RPC refuses the full block (`eth_getBlockByNumber` with `true`) that viem's replacement check asks for, as the Silent Data gateway does, it waits again without that check, for the time the first wait left of the caller's `timeout`. `isFullBlockRequestError` tells that failure from any other. The deploy CLI uses it for every receipt it waits for. On an RPC that returns full blocks nothing changes.

  Paymaster SDK: the `wait()` of every write uses `waitForReceipt`, so a console write on Silent Data no longer fails after the transaction was mined. `readImplementationWithSource` sends at most `IMPLEMENTATION_LOG_REQUESTS_PER_READ` (100) `eth_getLogs` requests per read, and takes an optional `{ fromBlock, maxChunks }`. The client config gains `deployBlock`, which `fromRegistry` sets from the registry.

### Patch Changes

- Updated dependencies [9191197]
- Updated dependencies [7031e4a]
- Updated dependencies [7b1d056]
- Updated dependencies [9191197]
  - @appliedblockchain/giano-contracts@7.2.0

## 7.1.0

### Minor Changes

- 120ed8a: Read the proxy implementation without `eth_getStorageAt` (Silent Data, H6).

  `proxyImplementation` now falls back to the proxy's latest `Upgraded` event when the RPC refuses the method `eth_getStorageAt`. Any other storage-read error, such as a timeout or a rate limit, is raised as before. When the fallback fails too, the error carries the storage-read error as `cause`.

  The fallback reads logs in spans of at most 9,000 blocks, counted inclusively. The walk stops at the optional `fromBlock` (such as the proxy's deployment block). One read sends at most `maxChunks` requests (default 1,000, a non-negative safe integer); at the limit it throws, and the next read through the same client continues the search further back. The result is kept per client, proxy and `fromBlock`, up to a checkpoint 64 blocks behind the head, so a later read on the same client reads only the newer blocks, and a reorganisation cannot leave a removed upgrade behind.

  `proxyImplementation` takes an optional third argument, `{ fromBlock, maxChunks }`. `proxyImplementationWithSource` returns `{ implementation, source }`, where `source` is `"slot"` or `"logs"`: an answer from the logs is not verified against the implementation slot, and wallet-api's chain check and giano-doctor report it as a warning. New exports: `proxyImplementationWithSource`, `implementationFromUpgradedLogs`, `isMethodRefusedError`, `UPGRADED_TOPIC`, `UPGRADED_LOG_CHUNK`, `UPGRADED_LOG_MAX_CHUNKS` and the type `UpgradedLogWalkOptions`. giano-doctor and the paymaster SDK's `readImplementationSlot` use the same fallback.

  The deploy tooling (`contracts:deploy`, `deploy:cli core`, `contracts:provision`, `contracts:sponsorship`) refuses a paymaster implementation read from the logs, and does not reconcile the deployment record to it, unless the operator passes the new flag `--accept-unverified-implementation`. With the flag, it prints a warning. The deployer image takes `ACCEPT_UNVERIFIED_IMPLEMENTATION=true` for the same flag. `contracts:deploy` accepts the log answer without the flag for a paymaster proxy that the same run deployed, when the proxy's only `Upgraded` event, up to the head, is the one in its deployment transaction and names the implementation the run deployed.

  Paymaster SDK: the new `readImplementationWithSource()` returns `{ address, source }`. `getImplementationCode()` also returns `source`, and `HealthContext.implementation` takes an optional `source`. `getHealth()` reports a release read from the logs as a warning, "implementation is a release, but not verified", not as a pass.

### Patch Changes

- 5172a2f: Log reads narrow down to a 200-block span, not 250, when a node refuses a wider one. `https://sepolia.base.org` serves at most 200 (`eth_getLogs is limited to a 200 range`), so every log read against it failed once narrowing stopped at 250.
- 072c3a9: Remove every non-null assertion (`!`) and explicit `any`. Biome now rejects both. No exported API or type changes, and valid input behaves as before. Changes for invalid input:
  - `createGianoProvider` throws the real configuration error (`Unknown chain: N`, `No bundler for chain N`, …) when it cannot select `initialChainId`. Before, the error was an unhandled promise rejection, and the provider returned `gianoClient: undefined`.
  - Where a missing value used to cause a `TypeError`, the code now throws an error that names the missing value. For example, the provider throws `GianoError("Giano not connected: …")` when it has no chain state.
- Updated dependencies [3f3e8db]
- Updated dependencies [c08878a]
- Updated dependencies [c950c90]
- Updated dependencies [4e7d63e]
- Updated dependencies [120ed8a]
- Updated dependencies [5f5d4c4]
- Updated dependencies [77deabf]
- Updated dependencies [91333c4]
- Updated dependencies [08288d7]
  - @appliedblockchain/giano-contracts@7.1.0

## 7.0.1

### Patch Changes

- 2c4283a: Keep three string helpers linear on long input (CodeQL js/polynomial-redos). `isBlockRangeError` searches each sentence for "limited to a" and then "range" without a regex, `formatUnits` trims trailing zeros without a regex, and `toBase64Url` removes at most two padding characters. The results for real input are unchanged.

  `formatUnits` now throws unless `decimals` is an integer from 0 to 255 (an ERC-20 `uint8`), and `describeTransaction` treats a token whose resolver returns an invalid `decimals` value as unresolved. An invalid `nativeCurrency.decimals` makes `describeTransaction` return `unknown` with reason `decode-failed`; it still never throws.

  - @appliedblockchain/giano-contracts@7.0.1

## 7.0.0

### Minor Changes

- 1add735: `GianoPaymasterClient.getAdminEvents({ range, kinds, timelock, tenantId })` reads the privileged changes to the paymaster and, given its address, its timelock, in one window of blocks: role changes, fees, parameters, signers, pause, upgrades, tenant registration, state and funds, and the timelock's schedule, execute, cancel, delay and role events. Each comes decoded (roles by name, timelock calls decoded), newest first, with its block time, transaction sender and actor, and the window returns `older` to page back like `getSponsorships`. `PAYMASTER_ADMIN_EVENTS` and `TIMELOCK_ADMIN_EVENTS` list what is read; a test fails when the contracts gain an event in neither list nor the excluded ones.

  The list includes the paymaster's stake changes (the EntryPoint's `StakeLocked`, `StakeUnlocked` and `StakeWithdrawn` for it). The actor is the timelock for a paymaster change it executed and for its own delay changes, a funding's `from`, and never the EntryPoint. On a tenant's page, a `Cancelled` of an operation that changed the tenant is kept. A `FunctionDelayChange` names its function only when its target is the paymaster.

- 1ad28db: `getAdminEvents({ tenantId, allCancellations: true })` keeps every `Cancelled`, for a caller that pages through windows and matches a cancellation to its operation in another window. The CLI's `health` warns when `--timelock-delays` is given without `--timelock`.
- dcc60d8: `GianoPaymasterClient.renounceRole(role, account)` gives up a role the connected wallet holds. `revokeRole` also accepts `"DEFAULT_ADMIN_ROLE"`, so a deployment where somebody holds it anyway can have it revoked by another holder.
- 6285a54: `GianoTimelockClient` proposes changes to the timelock itself: `proposeUpdateDelay`, `proposeSetFunctionDelay`, `proposeGrantTimelockRole` and `proposeRevokeTimelockRole`, built on a new public `timelockCall`. `cancelCalldata(id)` encodes a cancel from the id alone, for an operation whose scheduling is older than the blocks read.
- bac9b42: `assessHealth(overview, context)` takes the paymaster's timelock and the code at its implementation. With a timelock, it checks that the timelock alone holds the four timelocked roles and that no delay is below its published value; without one, a single warning says no timelock is configured, in place of the "verify this is the timelock" warning on each role. The implementation is matched to a contracts release, and code that is no release fails. `getHealth()` passes the implementation itself and takes the timelock; `getImplementationCode()` and `timelockDelays(config)` supply the rest.

  Given expected delays that leave a name out, the delay check warns and names each one rather than passing it. An implementation that matches no release names the newest release the SDK knows, so a newer release reads as an SDK to update. `readImplementationSlot()` reads the ERC-1967 slot without throwing on an empty one. The CLI's `health` checks the timelock with `--timelock`, against `--timelock-delays` when given.

- 59d2fd8: `GianoPaymasterClient.getImplementation()` reads the implementation behind the proxy from the ERC-1967 slot, and `upgradeToAndCall(implementation, data?)` sends an upgrade from a wallet that holds `UPGRADER_ROLE`, as on a devnet. `ERC1967_IMPLEMENTATION_SLOT` is exported. On a handed-off deployment, keep proposing upgrades through `timelock(...).proposeUpgrade`.

### Patch Changes

- 6285a54: Writes from `GianoPaymasterClient` and `GianoTimelockClient` are sent with a fifth more gas than the node estimates. A bare estimate can be exactly the gas a call is charged after refunds, and a call that clears storage (cancelling a timelock operation, revoking a role) then runs out of gas and reverts.
- 101aabe: Log reads narrow their window when wallet-api's platform read relay refuses the span ("… spanning at most 10000 blocks"), as they already do for the hosted RPCs' refusals, instead of failing on every read.
- Updated dependencies [fd2ef19]
- Updated dependencies [7938cef]
- Updated dependencies [43a6ddc]
- Updated dependencies [af3fd88]
- Updated dependencies [8f28872]
- Updated dependencies [a8ceffb]
- Updated dependencies [68eadca]
- Updated dependencies [75a6c17]
- Updated dependencies [08bd62d]
  - @appliedblockchain/giano-contracts@7.0.0

## 6.0.1

### Patch Changes

- @appliedblockchain/giano-contracts@6.0.1

## 6.0.0

### Patch Changes

- Updated dependencies [4c85f2e]
  - @appliedblockchain/giano-contracts@6.0.0

## 5.0.0

### Minor Changes

- b448e54: Put critical paymaster admin operations behind a timelock (G9). `setTenantWithdrawAddress` moves from `TENANT_ADMIN_ROLE` to a new `WITHDRAW_ADDRESS_ADMIN_ROLE`, so a holder of the tenant-admin role can no longer redirect withdrawals. New `GianoTimelock` contract (in release v2): an OpenZeppelin `TimelockController` with its own delay per function, which holds `ROLE_ADMIN`, `UPGRADER_ROLE`, `FEE_ADMIN_ROLE` and `WITHDRAW_ADDRESS_ADMIN_ROLE`. The package exports the timelock policy and proposal encoders (`TIMELOCKED_OPERATIONS`, `encodeTimelockProposal`, `safeTransactionBatch`, …) and `gianoTimelockAbi`. The deploy CLI gains `timelock`, `handoff` and `upgrade --timelock`, and `giano-doctor chain --timelock` checks the topology and delays.

  Timelock support (G9). `GianoTimelockClient` (or `paymaster.timelock(address)`) reads a GianoTimelock's per-function delays, lists its operations with their state and ETA from the timelock's logs, builds a proposal for each timelocked paymaster action (default fee, tenant fee, withdrawal address, role grant and revoke, upgrade) with the delay the timelock enforces plus the Safe Transaction Builder batch, and executes a ready operation where executors are open. `WITHDRAW_ADDRESS_ADMIN_ROLE` joins the role list and `setTenantWithdrawAddress` is documented under it rather than `TENANT_ADMIN_ROLE`; every role description now says whether it is `timelocked`, and a `MissingRoleError` for a timelocked role says to propose the call. The `giano-paymaster` CLI gains `--timelock` (timelocked commands print the proposal instead of sending, `--safe-json` writes the batch), `upgrade`, and `timelock status | pending | execute`.

### Patch Changes

- Updated dependencies [95a40c2]
- Updated dependencies [00f0c39]
- Updated dependencies [544ac79]
- Updated dependencies [b448e54]
- Updated dependencies [eb8a25f]
  - @appliedblockchain/giano-contracts@5.0.0

## 4.0.0

### Patch Changes

- 01b008f: Source linted and formatted with Biome (its default configuration) instead of ESLint. No change to
  any export or its behaviour: event listeners are still called the same way, now from callbacks that
  return nothing.
- 762221a: Built with tsdown instead of tsup (which is no longer maintained). Declarations are generated from
  source by oxc (`isolatedDeclarations`) rather than by the TypeScript compiler, so exported functions
  and constants now carry explicit types. Same entry points, file names and runtime exports; every
  export's type is equivalent to before (checked by mutual assignability, and member by member for
  classes), and the declarations compile with TypeScript 5.0.4 through 7.0.

  - `giano-wallet-core`: `createGianoProvider(...).gianoClient` is typed as viem's `PublicClient`.
    The previous declaration printed an expansion of it that viem's `PublicClient` did not accept, so
    passing it to anything typed `PublicClient` failed to compile. It also exports the
    `ReplaySafeTypedData` type that `toReplaySafeTypedData` returns.
  - Bundles keep their JSDoc comments, and `giano-paymaster-sdk`'s library bundle no longer shares a
    chunk with its CLI.

- bb23680: Built and typechecked with TypeScript 7 only. No API changes. Consumers need TypeScript 5.0.4 or later, as before.

  - `giano-wallet-core`'s declarations no longer import viem internals by relative path
    (`../../types/misc.js` and three more), which failed to resolve in a consuming project with
    `skipLibCheck` off. The inferred `createGianoProvider` return type is printed in a different
    member order; the type is the same.
  - Classes with constructor parameter properties (the SDK error classes, `TransportRpcError` and
    friends) now declare those fields in the emitted JavaScript, as `tsc` does for an ES2022 target.
    Each field is assigned in the same constructor, so instances are unchanged.
  - Declaration bundles list type-only exports in a separate `export type { … }` clause.

- Updated dependencies [01b008f]
- Updated dependencies [bc75e86]
- Updated dependencies [762221a]
- Updated dependencies [bb23680]
  - @appliedblockchain/giano-contracts@4.0.0

## 3.1.1

### Patch Changes

- @appliedblockchain/giano-contracts@3.1.1

## 3.1.0

### Patch Changes

- Updated dependencies [344a793]
  - @appliedblockchain/giano-contracts@3.1.0

## 3.0.0

### Minor Changes

- dedd314: Read logs in one window at the head instead of reconstructing history from genesis.

  `getTenantSlugs` and `getSponsorships` asked for `earliest`..`latest` in a single `eth_getLogs`.
  Hosted endpoints refuse that — Base Sepolia answers `eth_getLogs is limited to a 10,000 range`
  (-32614) — so both failed outright on every chain but a local devnet.

  Walking the range a window at a time would have unbroken them and then broken them again later:
  that walk grows by about five windows a day on a two-second chain, so a read that takes 2s against
  a week-old deployment takes 43s at six months and is refused outright before two years. Both reads
  are now a **single query over a window ending at the head**, which costs the same on a chain's
  first day as on its ten-thousandth.

  Both return the range they covered and the window before it, so a caller pages backwards
  explicitly:

  ```ts
  let page = await paymaster.getSponsorships();
  let records = [...page.records];
  while (records.length < 100 && page.older) {
    page = await paymaster.getSponsorships({ range: page.older });
    records = [...page.records, ...records]; // older first: the result stays newest-last
  }
  ```

  The span narrows on its own when a node's cap is tighter than the default 9,000, and the client
  keeps the span that worked, so `logWindow` only ever saves a discovery round trip.

  `getTenantSlugs` also takes a `tenantId`, filtered on the indexed topic, so hunting one known
  tenant's label backwards is the node skipping windows rather than the caller downloading and
  discarding them.

  **Breaking:** `getSponsorships()` returns `{ fromBlock, toBlock, older?, records }` rather than an
  array, and `getTenantSlugs()` returns `{ fromBlock, toBlock, older?, slugs }` rather than a `Map`.
  Both took `fromBlock`/`toBlock` options and now take a single `range` inside an options object.
  `listTenants({ withSlugs: true })` still folds labels in, but a caller that needs to know _which_
  blocks they came from — to say so on screen, or to page back for the ones that predate them — has
  to call `getTenantSlugs` itself, since only that returns the window.

- 42753c8: Make the paymaster's tenant roster enumerable on-chain, and add a client library for it.

  `GianoPaymaster` gains an append-only set of registered tenant ids and four views over it —
  `tenantCount`, `tenantIdAt`, `getTenantIds` and `getTenants(start, count)`, the last returning each
  id paired with its full accounting record. Previously the roster could only be reconstructed by
  replaying `TenantRegistered` logs, which meant no client could list tenants or compute
  `Σ balances` from view calls alone. The new field is appended to the ERC-7201 namespace, so the
  storage layout change is additive and upgrade-safe; the committed layout snapshot moves with it.

  `@appliedblockchain/giano-paymaster-sdk` is new: a viem client covering every read and write on the
  paymaster, with the signer injected by the caller so the package never handles key material. Writes
  are simulated before signing, so a missing role arrives as a typed error naming the role rather
  than a reverted transaction. It also carries the role catalogue, tenant-id conversion, and the
  deployment health checks `giano-doctor` runs, as a pure function of an overview. Ships with a
  narrated walkthrough (`pnpm paymaster:demo`) and a management CLI (`giano-paymaster`).

### Patch Changes

- b6a635f: Pin Giano siblings exactly in published tarballs. Inter-package dependencies move from `workspace:^`
  to `workspace:*`, which pnpm rewrites at pack time to the sibling's exact version rather than a
  caret range — so installing one of the six installs that release, not a resolution across two.
- Updated dependencies
- Updated dependencies [42753c8]
- Updated dependencies [42753c8]
- Updated dependencies [5b8b279]
- Updated dependencies [62a5d2c]
- Updated dependencies [fcd51ea]
  - @appliedblockchain/giano-contracts@3.0.0
