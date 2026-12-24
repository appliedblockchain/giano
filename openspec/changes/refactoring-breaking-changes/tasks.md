# Tasks

Every group ends with its own checks: `pnpm lint`, and the typecheck and tests of the packages it touched. Each
item is one commit named after its id. The survey's line references predate #496; locate each symbol by name.

## 1. Wallet SDK: errors, shims, transport

- [x] 1.1 SDK-3: add `WalletApiError { code, status? }` in wallet-core, make `WalletManagementApiError` and `SponsorshipRefusedError` subclasses, give the injection's no-session and session-replaced failures the codes `no-session` and `session-replaced`; verify with new cases in `wallet-api-http.test.ts` and `provider-injection.test.ts`, and that wallet-kit's `failure-code` tests pass
- [x] 1.2 B1: remove `setConnectChoice`, `ChainType.HARDHAT`, the controller's `signInWithExistingPasskey`, the third parameter of `passkeyName`, `backendChainDescriptorSchema`, `SendTransactionFnParams`, the connector's `giano:sdk:session` migration and the `/not connected/i` message match; verify with `git grep` showing no source use, and the wallet-core, connector and wallet-kit suites passing after their tests are rewritten to the remaining API
- [x] 1.3 B8: host peeks at the version and sends the `protocol-version` nack to the pinned origin only; remove `capabilities` from the schemas and both option types; inject the real package version as `sdkVersion` and `walletVersion` (tsdown `define`, Vite for the two wallet UIs); verify with new `transport.test.ts` cases for the nack, for a peer that still sends `capabilities`, and for the version value
- [x] 1.4 B7: add the `giano_*` names and `giano_waitForUserOperationReceipt` / `giano_getSignOutHandle` to `WALLET_METHOD_TABLE`, add the alias map, normalise incoming names in the wallet host and the provider, make the connector send the new names, and refuse an unknown method with `4200` instead of forwarding it to the node; verify with `methods.test.ts`, host tests for each alias getting the same consent, a provider test that an unknown method sends no RPC request, and the connector test
- [x] 1.5 Update `specs/WALLET-SDK-SPECS.md`, `specs/DEVELOPER-GUIDE.md`, `specs/INTEGRATION.md`, `specs/MULTICHAIN_SPECS.md` §5 and the connector README for 1.1 to 1.4; verify with `git grep` that the old method names appear only where the alias window is described and in the demo

## 2. Wallet SDK: provider, host, management

- [x] 2.1 B11: `createGianoProvider({ chains: [...] })` validated at construction, returning the provider; remove `gianoClient`; remove `onCredentialKey`, `decodeUserId`, `getNameForWallet`, `submitUserOperation` and the address return of `onCredentialCreated` from `GianoProviderInjection` and its validation hooks; require fee estimation at construction; verify with rewritten `provider.test.ts` multi-chain cases, new construction-failure cases, and `provider-injection.test.ts`
- [x] 2.2 B17 (SDK half): wallet-kit `failureCode` maps the relay's JSON-RPC codes `-32020` to `-32023` to the failure codes the REST route produced; `runtimes.ts` builds the provider from the new options; verify with new `failure-code.test.ts` cases and `runtimes.test.ts`
- [x] 2.3 B9: `createWalletHost({ screens })`, the synchronous screen check in the host handler, and `PendingRequest` as a union with the per-kind actions of design D7; update `react.ts`; verify with host tests for each undeclared screen (refused or skipped as specified), and the unchanged dispatch-timing test from #496
- [x] 2.4 B9 (UIs): wallet-web declares all screens and its views read typed payloads without casts; wallet-byo declares `connect`, `transaction`, `sign`, `manage`, `refusal`; verify with typecheck of both UIs and the e2e specs `connect-choice`, `wallet-flow`, `member-invites`, `byo-wallet`
- [x] 2.5 B10: `dismiss()` on every step, shared `FlowError` and `FlowDone`, `flow` in `ManagementState`, no `dismissFlow` and no flow getter; keep `decline` on the fingerprint steps; update wallet-web's `views/manage/*` and wallet-byo's `manage.ts`; verify with the management test files (about 104 step assertions), a new test that `decline` still records a fingerprint mismatch, and the e2e `wallet-management` and `multi-device` specs
- [x] 2.6 KIT-7: pairing links and the host's invite path use `walletOrigin`; `useManagement` passes it; verify with the changed `rename-and-lifecycle` test and a new pairing-URL test
- [x] 2.7 B16 (kit and wallet-web): `loadWalletConfig` accepts the chain list only; wallet-web keeps one config template and a one-entry dev config; verify with `config.test.ts` rewritten and a case that the former flat shape fails with a message
- [x] 2.8 B2: curated export lists for wallet-core, paymaster-sdk and contracts; contracts subpaths `./abis`, `./addresses`, `./chains`, `./timelock` in `exports`, `files` and the tsdown entries; an export-list test per published package; verify with typecheck of every workspace consumer, `pnpm -r build`, and `npm pack --dry-run` listing the subpath files
- [x] 2.9 Update `specs/WALLET-SDK-SPECS.md` (host options, `PendingRequest`, `ManagementFlow`), `specs/WALLET-SDK-REQUIREMENTS.md` (WK-06, WK-25), `specs/MULTICHAIN_SPECS.md` §7, and the wallet-kit and wallet-core READMEs; verify by reading each changed section against the code

## 3. wallet-api

- [x] 3.1 API-3: `RuleWriteError` and the route-local refusals become `ApiError` subclasses; hand-built refusals throw; verify that the platform and sponsorship API tests pass unchanged and `openapi:check` shows no diff
- [x] 3.2 B6: whole-byte and 64-digit patterns in `schemas/userop.ts`; verify with new odd-length and oversized cases in the relay tests, wallet-core's `encoding.test.ts` still accepted, and the regenerated `openapi.json`
- [x] 3.3 B4: carry the tenant slug in the sponsorship decision event and the wallet-management audit helper; verify with a new `/metrics` scrape test asserting `tenant="<slug>"` on the three metrics
- [x] 3.4 B5: `src/http/pagination.ts` with the generalised cursor; `limit` + `cursor` in and `nextCursor` out on the eleven endpoints of design D4; the console's `platform-api.ts`, `usePlatformHistory` and tenant page follow; verify with a two-page test per endpoint, a same-timestamp boundary test for `/spend`, a `before=` refusal test, and the console's `platform-api.test.ts` and `platform-read.test.ts`
- [x] 3.5 B3: strip `allowlist` when stored settings and history are parsed, refuse it in a body, require `If-Match` (428), delete the mirror and reconcile code and the boot and housekeeping reconcile; move `provision-sponsorship.ts`, `e2e/devnet/provision-sponsorship.mjs` and `sponsorship.spec.ts` to `If-Match` and the rules routes; verify with tests for a stored leftover key, the 400 and the 428, rules untouched at boot, `provision-sponsorship.test.ts`, and no migration added
- [x] 3.6 B17 (API half): `requireChain` without the sole-chain rule and without `params[2]`; remove chainless `/v1/rpc` and `/v1/bundler` and `POST /v1/userops`, keeping its two GET routes; verify with tests for `400 chain-required` on a one-chain stack, 404 on the three removed routes, the relay applying policy, duplicate and rate-limit handling, and the e2e `multichain` spec updated to expect the removal
- [x] 3.7 B16 (API): remove the single-chain branch and its variables, add the named refusals of design D2, build the test harness and `openapi/generate.ts` on a one-entry `GIANO_CHAINS`; verify with config tests for each refused variable and the whole wallet-api suite
- [x] 3.8 API-6: `services/leader-lock.ts` with the same lock key; verify with `paymaster-watcher-lock.test.ts`, `paymaster-chain.test.ts`, `platform-drift.test.ts` unchanged and a test that pins the key string
- [x] 3.9 API-7: vitest `globalSetup` with one container and a template database, per-file cloned databases, database-scoped `stopPostgres` and lock test; verify that the test count is unchanged and the suite starts one container
- [x] 3.10 Update `services/wallet-api/README.md`, `specs/INTEGRATION.md`, `specs/PAYMASTER-SPECS.md`, `specs/PLATFORM-ADMIN-SPECS.md`, `specs/TRANSACTION-SUBMISSION-FLOW.md`, `specs/MULTICHAIN_REQUIREMENTS.md` (MC-47, MC-53, MC-88, MC-90, MC-132, Q2) and `specs/MULTICHAIN_SPECS.md`; verify with `openapi:check` and `git grep` for `/v1/userops` POST mentions, `before=` and `allowlist` in the settings sense

## 4. Deployment configuration (B16)

- [x] 4.1 Regenerate the spa-parity fixtures from `collect-envs.mjs` as they are today, as its own commit, and add `parity.test.mjs` to `ci.yml` and `scripts/ci-local.jobs.mjs`; verify that the job runs and passes, and that `check-ci-gate.mjs` and `check-ci-local.mjs` accept it
- [x] 4.2 Console, wallet-web, wallet-byo and demo entrypoints accept the chain document only and refuse the removed scalars by name; console `src/config.ts` loses the single shape; verify with regenerated fixtures and goldens rendered by the new entrypoints, new `err-*` fixtures for the refusals, `chains.test.mjs`, and `config.fixtures.test.ts`
- [x] 4.3 Compose: `docker-compose.reference.yml`, `docker-compose.chain.yml` and `docker-compose.infrastructure.aws.yml` pass documents; verify with `docker compose config` for each file and the env examples updated
- [x] 4.4 Helm: `config.chains` required, scalar values removed with a `fail` message, deployer job reads its chain from the list; verify with `helm template` for a one-chain and a two-chain values file and for a values file that still sets a removed value
- [x] 4.5 Terraform comments and `specs/INFRASTRUCTURE.md`, `specs/DEVELOPER-GUIDE.md`, `specs/CHAIN-ADOPTION.md`, `specs/ARCHITECTURE.md`, `specs/DEMO-SPECS.md`, `e2e/README.md` and the service READMEs; verify with `git grep` for each removed variable name outside the refusal code and its tests
- [x] 4.6 Run the main e2e suite and `pnpm test:demo` locally on the stack built from the branch; verify that both pass (run in CI at f29965fb, legs `main 1/2`, `main 2/2` and `reference demo`: Docker was unavailable on the development machine)

## 5. Paymaster SDK, CLI and console

- [x] 5.1 B12: one `getImplementation(options)`, no `getTenantIds`, `hasOnChainRoster` that rethrows transport failures, roster fallback only without a roster; the doctor's copy of the catch follows; the console's `useHealth` and `useImplementation` use the one read; verify with rewritten `client-upgrade.test.ts`, new `client-logs.test.ts` cases for a transport failure and for an old proxy, and `health.test.ts`
- [x] 5.2 PAY-6: `OnChainCard` and `PolicyFields` rows on the shared `Fact` (with a test id prop), one `useImplementation` behind both consumers; verify with typecheck, a unit test for the hook, and the e2e `platform-console` and `paymaster-admin` specs, checking `onchain-balance` and `onchain-fee` still resolve
- [x] 5.3 B13: per-program flag tables with unknown flags refused, `--yes` required for writes, `stake show|add`, `treasury show|withdraw`, `set-fee default|tenant|clear`, the four env names, the doctor reading the same timelock names; verify by reading every changed snapshot against the intended output, reporting how many of the 185 entries changed, and the demo CLI still parsing its own flags
- [x] 5.4 Update `packages/paymaster-sdk/README.md`, `docs/PAYMASTER-TIMELOCK-RUNBOOK.md`, `docs/E2E-DEV-KEYS.md`, `docs/key-ceremony.md` and `services/paymaster-admin/README.md`; verify by running each documented command form against the CLI test harness

## 6. Contracts tooling

- [x] 6.1 B14: the three key names everywhere, the `DEPLOYER_PRIVATE_KEY` refusal in every tool and in the paymaster CLI, the Helm deployer secret key, `operator.env.example`, the shell wrappers and `e2e/devnet/generate-state.mjs`; verify with `secrets.integration.test.ts`, `deployment-keys.integration.test.ts`, `provision-wrapper.test.ts`, `operations.test.ts`, a new test that `deploy:cli core` with the old name exits non-zero, and `git grep DEPLOYER_PRIVATE_KEY` showing only the refusal, its tests and `CANONICAL_DEPLOYER_PRIVATE_KEY`
- [x] 6.2 B15: `--chain` and `--chain-config` in the wizard, the launcher, the doctor and `rehearse.ts`; chain id from the profile with the RPC mismatch refusal; `--chain-id` only without a profile; no `ALTO_EXECUTOR_ADDRESS`; verify with `operations.test.ts`, `deployer-entrypoint.test.ts`, `profiles.test.ts`, new tests for the refused former flags, and `devnet:generate` reproducing `state.json`
- [x] 6.3 CON-4: capture the doctor's and the provisioner's output for every subcommand on the e2e devnet before the port; port `scripts/doctor/*`, `provision-paymaster.ts` and the address line of `provision-paymaster.sh` to viem with the output-preserving formatter; remove the ethers half of `signed-rpc.ts` and the `ethers` dependency (manifest and lockfile in their own commit); verify with an empty diff of the captured output, `provision.integration.test.ts`, `signed-rpc.test.ts`, and `test:deploy`
- [x] 6.4 Record B18 in `packages/contracts/NEXT-RELEASE.md`; verify that `git diff --stat` shows no file under `packages/contracts/src/` or `releases/`, and that `generated.ts` and `addresses.ts` are unchanged
- [x] 6.5 Update `packages/contracts/README.md`, `deploy/contracts/README.md`, `deploy/contracts/DEMO.md`, `docs/FRESH-DEPLOYMENT.md`, `docs/key-ceremony.md`, `docs/abip-compliance.md`, `specs/CHAIN-ADOPTION.md` and `specs/DEVELOPER-GUIDE.md`; verify with `git grep` for `--profile`, `--config ` and the old key name in docs

## 7. Repository tooling

- [x] 7.1 REPO-3: one `prChecks` in `scripts/lib/exec.mjs` with `cwd`, `timeout` and empty-answer options, used by the hook and the ledger; verify with `exec.test.mjs` cases for both callers' behaviour and `node --test .claude/hooks/pr-pipeline.test.mjs scripts/*.test.mjs`
- [x] 7.2 REPO-4: `PINNED_ANVIL_VERSION` in `e2e/devnet/lib.mjs`, the stale-pins entry pointed at it, a new entry for `FOUNDRY` in `ci-local.jobs.mjs`; verify with `check-stale-pins.test.mjs` and `node scripts/check-stale-pins.mjs`

## 8. Release and pull request

- [x] 8.1 Add one `major` changeset for the fixed group with the breaks listed per package, and an upgrade section in `specs/INTEGRATION.md` for integrators and in `specs/DEVELOPER-GUIDE.md` for operators; verify with `pnpm changeset status` reporting 10.0.0
- [x] 8.2 Run `openspec validate refactoring-breaking-changes --strict`, `pnpm lint`, `node scripts/check-pinned-versions.mjs` and the typecheck and tests of every package; verify that all pass and record the counts for the PR description
- [x] 8.3 Push the branch and open the draft PR on top of #496 with `gh stack submit`, titled `feat!: breaking refactorings from the codebase survey (G70)`, labelled `ci:full`, with the hazards of design D3 and D9 and the deployment order in the description; verify that the PR's base is `chore/refactoring-opportunities` and that its CI is green

## Workflow follow-up

- Suggest `/pr-pipeline finalize` when CI is green. The PR is a one-way door and needs a human reviewer.
- After 10.0.0 is published: bump `services/custom-example` to it and move the demo's source and the `demo-dapp` spec to the `giano_*` names.
- Archive this change during finalize.
