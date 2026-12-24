# Proposal

## Why

The codebase survey (ticket G70) split its findings in two. PR #496 did the refactorings that change nothing a
client, integrator or operator can observe. This change does the rest: the breaking items B1 to B17, which remove
compatibility code past its date, close a public surface that grew by accident, and give several interfaces one
shape where they have two to five. It also finishes the non-breaking parts #496 left out because they could not be
shown behaviour-neutral.

They are done together, in one major release, so integrators and operators migrate once.

## What Changes

Every item is a hard break: the old form is removed, not deprecated, unless stated. Our own callers (provision
scripts, e2e, the console, compose files, the Helm chart, docs) move in the same PR.

SDK packages (one major for the fixed group: contracts, wallet-core, wallet-transport, connector, tx-describe,
wallet-kit, paymaster-sdk):

- **BREAKING** B1: remove deprecated aliases and shims: `setConnectChoice`, `ChainType.HARDHAT`,
  the controller's `signInWithExistingPasskey`, the third parameter of `passkeyName`, `backendChainDescriptorSchema`,
  `SendTransactionFnParams`, and the connector's `giano:sdk:session` legacy key migration.
- **BREAKING** B2: wallet-core, paymaster-sdk and contracts export a curated list of names. Contracts gains the
  subpaths `./abis`, `./addresses`, `./chains` and `./timelock`.
- **BREAKING** B7: Giano's custom RPC methods are named `giano_*`. The wallet keeps accepting the five old names for
  this major, as the survey proposes; the connector sends only the new ones.
- **BREAKING** B8: the transport host answers a protocol version mismatch with a nack, `capabilities` leaves the
  handshake, and both sides report their real package version. `PROTOCOL_VERSION` stays 1.
- **BREAKING** B9: `createWalletHost` takes the list of `screens` the UI renders and refuses a request whose screen
  is not declared. `PendingRequest` is a union on `kind` with typed payloads and per-kind actions.
- **BREAKING** B10: every management flow step has `dismiss()`, error and done steps have one shape each, and the
  flow is part of `ManagementState`.
- **BREAKING** B11: `createGianoProvider` takes `chains: [{ chain, transport, bundler, factoryAddress }]`, validates
  it at construction and returns the provider. `GianoProviderInjection` loses the members no implementation needs.
- **BREAKING** B12: paymaster-sdk has one `getImplementation(options)`, no `getTenantIds`, and falls back to the log
  scan only when the proxy has no on-chain roster.
- SDK-3: wallet-core throws one `WalletApiError` for every wallet-api failure. KIT-7: pairing links honour
  `walletOrigin`.

wallet-api:

- **BREAKING** B3: the sponsorship `allowlist` field and its mirror are removed; settings writes require `If-Match`.
- **BREAKING** B4: sponsorship and wallet-management metrics carry the tenant slug, not the tenant UUID.
- **BREAKING** B5: every list and history endpoint pages with `?limit&cursor` and answers `nextCursor`.
- **BREAKING** B6: user-operation hex is validated as the bundler validates it.
- **BREAKING** B17: every chain-scoped route names its chain, the chainless `/v1/rpc` and `/v1/bundler` are removed,
  and `POST /v1/userops` is removed: operations are submitted through `/v1/bundler/:chainId` only.
- API-3, API-6, API-7: remaining hand-built error replies go through `ApiError`, the watcher's leader lock becomes
  its own module with the same lock key, and the test suite uses one Postgres container per run.

Configuration and operator tooling:

- **BREAKING** B16: the chain document is the only configuration shape for wallet-api, wallet-web, wallet-kit, the
  console, wallet-byo, the demo and the Helm chart. A scalar single-chain variable that is still set stops start-up
  with a message that names its replacement.
- **BREAKING** B13: `giano-paymaster` writes need `--yes`, commands have one meaning each (`stake show|add`,
  `treasury show|withdraw`, `set-fee default|tenant|clear`), unknown flags are refused, each value has one env name.
- **BREAKING** B14: one env name per signing key: `CANONICAL_DEPLOYER_PRIVATE_KEY`, `ROLE_ADMIN_PRIVATE_KEY`,
  `UPGRADER_PRIVATE_KEY`, and `PAYMASTER_PRIVATE_KEY` for the paymaster CLI. A tool that finds
  `DEPLOYER_PRIVATE_KEY` set refuses to run.
- **BREAKING** B15: every contract CLI selects a chain profile with `--chain <name>` or `--chain-config <file>` and
  takes the chain id from it. The `ALTO_EXECUTOR_ADDRESS` fallback is removed.
- CON-4: the doctor and `provision:paymaster` read and write through viem; `ethers` leaves the contracts package.
  PAY-6, REPO-3, REPO-4: the remaining console, hook and pin duplicates.

Not in this change:

- B18 (Solidity source clean-ups). It is recorded in `packages/contracts/NEXT-RELEASE.md` for the next contract
  release. No file under `packages/contracts/src/` or `releases/` changes.
- The suspected defects D3, D4, D5, D6 and D8. D2 and D7 close as a consequence of B9 and B12, and D6 as a
  consequence of B13.
- The demo dApp (`services/custom-example`) keeps sending the old RPC names, because it installs the published
  connector. It moves after the release is published.

This change reverses requirements that were decided on purpose. The developer confirmed it for B11, B16 and B17:

- MC-47, MC-88, MC-90, MC-132 and WK-06 (the single-chain shorthand), by B16.
- MC-53 and decision Q2 (the chain may be omitted when one is served), by B17.
- WK-25 (the kit must not need a newer wallet-api): a kit of this major needs a wallet-api of this release.

## Capabilities

### New Capabilities

- `wallet-api-chain-selection`: how wallet-api is told which chains it serves, how a request names its chain, and
  the one route through which user operations are submitted.
- `list-pagination`: the paging contract of wallet-api's list and history endpoints.
- `wallet-rpc-methods`: the names of the wallet's custom RPC methods and what happens to a name the wallet does not
  know.
- `wallet-transport-handshake`: what the dApp and the wallet exchange when the popup opens, including a version
  mismatch.
- `wallet-host-screens`: which request kinds a wallet UI declares it renders, and what a pending request carries.
- `wallet-management-flows`: the common vocabulary of the management controller's flows.
- `wallet-provider-config`: how a wallet origin configures the provider's chains, and the hooks it injects.
- `sdk-public-surface`: what the published packages export, and the single error type for wallet-api failures.
- `paymaster-sdk-reads`: the paymaster SDK's implementation and tenant roster reads.
- `paymaster-operator-cli`: the `giano-paymaster` command line: confirmation, commands, flags and env names.
- `operator-tool-conventions`: the env name of each signing key and the chain profile flags, across the contract
  tools.
- `service-metric-labels`: the value of the `tenant` label on wallet-api's metrics.

### Modified Capabilities

- `spa-container-runtime`: the SPA images accept the chain document only.
- `demo-deployment`: the demo no longer accepts the scalar chain pair.
- `local-silent-data-chain`: wallet-byo no longer accepts the `CHAIN_ID` / `CHAIN_B_ID` pair.
- `passkey-device-preference`: one chain configuration shape.
- `userop-relay-policy`: no single-chain allowlist variables; strict user-operation hex.
- `tenant-transaction-mappings`: the chain is always named.
- `sponsorship-rules`: the `allowlist` compatibility requirement is removed; `If-Match` is required.
- `tenant-administration`: tenant history pages by `cursor`.
- `platform-console-relay-policy`: relay policy history pages by `cursor`.
- `passkey-identification`: the naming step is enabled by declaring its screen.
- `production-key-ceremony`: the scenario names the canonical deployer's variable.
- `restricted-chain-support`: the scenario names the canonical deployer's variable.

## Impact

- **Published packages**: one major (10.0.0) for the fixed group. Integrators with a bring-your-own wallet UI
  change their `createWalletHost` call, their request views and their management views. dApps on the connector
  change nothing unless they call the five renamed RPC methods directly.
- **wallet-api**: routes removed or changed (`openapi.json` changes), settings writes need `If-Match`, metric label
  values change (dashboards and alerts keyed on a tenant UUID stop matching; none are in this repository). No
  database migration: the stored `allowlist` key is ignored, not deleted, so a rolling deploy stays safe.
- **Version skew**: a wallet origin of an earlier major posts to `POST /v1/userops` and gets 404 from this
  wallet-api. wallet-api and the wallet origin are deployed together; the stock wallet moves with the release, a
  tenant's own wallet must be rebuilt on the new kit before its wallet-api is upgraded.
- **Operators**: env names and CLI flags in runbooks, the reference compose file and the Helm chart's default
  profile change. A deployment still on the scalar chain variables does not start until it sets the chain document.
  The dev environment's Terraform already uses the documents.
- **Merge danger**: one-way door (wire format, routes, configuration). It needs a human reviewer.
- **Dependencies**: `ethers` is removed from `packages/contracts`. Nothing is added.
- **Docs**: `specs/MULTICHAIN_*`, `WALLET-SDK-*`, `INTEGRATION.md`, `DEVELOPER-GUIDE.md`, `INFRASTRUCTURE.md`,
  `PAYMASTER-SPECS.md`, `PLATFORM-ADMIN-SPECS.md`, `TRANSACTION-SUBMISSION-FLOW.md`, `CHAIN-ADOPTION.md`, the
  runbooks under `docs/` and `deploy/contracts/`, and the package READMEs.
