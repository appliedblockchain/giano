# Design

## Context

See `proposal.md` for the motivation and the list of items. The survey report is the source of each item; its file
and line references predate PR #496, which split most of the files it names. This design was written against the
code as it is on `chore/refactoring-opportunities` (ea256b3b), and it answers the hazards found there that the
survey did not have.

Constraints that shape the approach:

- The seven published packages are one changeset `fixed` group, so one major changeset moves all of them to 10.0.0.
  Services are in the changeset `ignore` list.
- `services/custom-example` (the demo) is outside the workspace and installs the published connector (9.8.0). The
  e2e `demo` leg runs it against the wallet of the branch. Whatever the wallet stops accepting from a 9.x connector
  breaks that leg until 10.0.0 is published.
- The documented deployment order is wallet-api, then the wallet origin, then the connector. A new wallet with an
  older connector is a normal intermediate state.
- wallet-api is deployed with a rolling update, and migrations run in an init container before the new tasks start.
  For a while, old and new replicas serve together.
- No file under `packages/contracts/src/` or `releases/` may change (B18 is out).
- The PR is stacked on #496 and must not be squashed, because #496 is a branch of merge commits.

## Goals / Non-Goals

**Goals:**

- Each item lands as its own commit, named after its id, so the PR can be read item by item.
- Every removed input fails loudly. Nothing that used to be accepted is silently ignored.
- A rolling wallet-api deploy stays safe for sponsorship data.
- The branch's own CI stays green, including the e2e `demo` leg, without weakening a check.

**Non-Goals:**

- Alias windows, except the one the survey itself proposes (B7).
- A database migration.
- Flows as plain data with `controller.act(action)` (the long-term half of B10).
- A shared schema package between wallet-api and the bundler (the optional half of B6).
- Updating the demo's source to the new RPC names. It needs the published 10.0.0.

## Decisions

### D1. One PR, one commit per item, in dependency order

Order: SDK-3, B1, B8, B7, B11 with the wallet-core half of B17, B9, B10, KIT-7, B2 (SDK side); API-3, B6, B4, B5,
B3, the wallet-api half of B17, B16, API-6, API-7 (wallet-api); B12, B13, B14, B15, CON-4, PAY-6 (paymaster and
contracts); REPO-3, REPO-4. B2 comes last on the SDK side because the export lists are computed from what the
finished code uses.

Alternative: one PR per area, as a deeper stack. Rejected: the developer asked for one PR, and the items share one
major changeset and one set of prose specs.

### D2. Removed inputs are refused by name

For every removed env variable, flag and option there is an explicit refusal:

- wallet-api's env schema is a plain object that drops unknown keys, so the removed scalars get an explicit check
  in `config/chains.ts` that fails with "`RPC_URL` is no longer read: set `rpcUrl` in the `GIANO_CHAINS` entry".
- The SPA entrypoints and `wallet-byo/chains.mjs` do the same for their scalars.
- `DEPLOYER_PRIVATE_KEY`: `deploy:cli core` with no key runs as a verify-only deployment, so an operator who still
  sets the old name would get a silent no-op. Every contract tool and the paymaster CLI therefore exits when the
  variable is set, naming its replacement for that tool.
- CLI flags: `--config`, `--profile`, `GIANO_PROFILE` and the old positional forms of `stake`, `treasury` and
  `set-fee` exit with the new spelling.

These refusals are the migration aid. They stay until the next major.

Alternative: ignore leftovers. Rejected: a deployment would start with a chain list that silently differs from what
its environment says.

### D3. B3: ignore the stored `allowlist` key, do not delete it

The `allowlist` is a key inside the jsonb `tenant_sponsorship.config` (and in history rows), not a column. Two
facts make deleting it dangerous:

- A replica of the previous release treats a missing key as an empty allowlist and, at its next hourly tick or
  settings write, deletes every legacy rule.
- The settings schema is strict, so new code that merely drops the field would read every stored row as invalid and
  deny sponsorship.

So the new release strips `allowlist` when it parses stored settings and history rows, never writes it, refuses it
in a request body with 400, and removes the mirror and reconcile code. There is no migration. A later release can
delete the key once no replica of the mirroring release can run.

What is left is a window during the rolling deploy: if a rule is changed through the rules routes on a new replica
and an old replica then runs its reconcile, the old replica sets the legacy rules back to the stored allowlist. The
PR description states it, and the deployment note says not to write rules while the deploy is in progress. Rolling
back after rules were written has the same effect; the survey already lists rollback as unsafe.

The mirror rewrite also bumped the settings `version` on a rules write. That stops: the settings version now moves
only on settings writes (see the `sponsorship-rules` delta).

`provision-sponsorship.ts`, `e2e/devnet/provision-sponsorship.mjs` and the e2e spec move to `If-Match` plus the
rules routes. `SPONSOR_ALLOWLIST` and `SPONSORSHIP_CONFIG` stay as the provisioning scripts' own input format: they
are the script's interface, not wallet-api's.

### D4. B5: one cursor codec, keyed on (time, tiebreak)

The existing codec (`sponsorship-rule-store.ts`) is base64url of `<created_at µs>|<uuid>`. It moves to
`src/http/pagination.ts` and its second part becomes an opaque string, so it serves tables without a uuid:
`sponsorship_settlements` pages on `(observed_at, userop_hash)`. Every listed endpoint orders by its time column and
the tiebreak, descending. Response field names for the entries stay (`entries`, `revisions`, `decisions`, ...);
`next` becomes `nextCursor`. Endpoints that had no paging (`sponsorship/history`, `decisions`, `tx-mappings/history`,
`platform/admins/history`) gain it.

`tenant_sponsorship_history` is indexed on `(tenant_id, created_at)` without the chain. The page size is at most
200 and the table holds one row per settings write, so no index is added.

Short bounded lists (tenants, admins, chains, credentials, pending additions) are not paged.

### D5. B7: new names, with the survey's alias window in the wallet only

The survey's proposal for B7 includes accepting the old names for one major, and the demo constraint makes that
necessary: without it the e2e `demo` leg fails until a release exists. So:

- `WALLET_METHOD_TABLE` gets the five `giano_*` names (and `giano_waitForUserOperationReceipt` and
  `giano_getSignOutHandle`, which are outside the table today).
- An `aliases` map in wallet-transport maps each old name to its new one. The wallet host and the wallet-core
  provider normalise an incoming method name through it before any check, so an alias gets the same grant and
  consent checks.
- The connector sends only the new names. Its wagmi connector property `waitForUserOperationReceipt` is a function
  name, not an RPC method, and stays.

A related defect is fixed here because the rename exposes it: a method name in no method set skips the grant and
consent checks and is forwarded to the chain RPC. After this change the wallet forwards only the methods listed as
chain reads and answers `4200` for the rest.

### D6. B8: no protocol version bump

The envelope's version is a zod literal, and a client handshakes only after a valid `ready`. Raising
`PROTOCOL_VERSION` would make every older peer time out, with or without a nack. Dropping `capabilities` does not
need a bump: the schemas default the field and strip unknown keys, so old and new peers parse each other. The
version stays 1.

The nack works as follows: before `parseTransportMessage`, the host peeks at the raw message; if it is a handshake
from the pinned origin with another `version`, the host answers a nack stamped with the sender's version, so the
sender can parse it.

`sdkVersion` and `walletVersion` are injected at build from each package's `package.json` (a tsdown `define` in
`tsdown.base.mts`; wallet-web and wallet-byo read their own version the same way through Vite).

### D7. B9: `screens`, and a union with per-kind actions

`screens` is required. Mapping from the old options: `nameNewPasskeys` is the `created` screen, `accountSelection`
is `account-mismatch`, `pendingMembers` is `pending-members`. `invite` and `refusal`, ungated today, become
declared screens. `appPasskeyNames` is not a screen and stays an option.

`PendingRequest` members and their actions:

| Kind | Payload field | Actions |
|---|---|---|
| `connect` | `offer` | `approve`, `approveAlternative?`, `approveNewAccount?`, `reject` |
| `account-mismatch` | `notice` | `approve`, `approveAlternative`, `reject` |
| `transaction` | `calls`, `params` | `approve`, `reject`, `sessionEnded` |
| `sign` | `params`, `calls?` | `approve`, `reject` |
| `invite` | `label` | `approve`, `reject` |
| `refusal`, `created`, `manage`, `pending-members` | `notice` where there is one | `close` |

`method`, `dappOrigin`, `chainId`, `chainName` and `runtime` are common to all members. wallet-web's views drop
their casts. wallet-byo declares `connect`, `transaction`, `sign`, `manage` and `refusal`, which closes D2 of the
survey (an invite rendered as a signature screen): the host now refuses `giano_inviteMember` there.

The rule that no `await` sits between a check and the provider call (see #496, KIT-3) holds: the screen check is
synchronous and runs with the existing guards.

### D8. B10: common base, `decline` kept where it means something

`cancel`, `back` and `controller.dismissFlow()` are three spellings of leaving, and all become `dismiss()` on the
step, with the existing behaviour of `dismissFlow` (it cancels an unsettled slot). `decline` is not a synonym:
on the fingerprint steps it records a fingerprint mismatch, which raises the WM-52 alert. It stays as a separate
action on those steps only.

`FlowError` is `{ step: "error", code, message, retry? }` for every flow; flows that had no code get the code
`failureCode` already computes. `FlowDone` is `{ step: "done", ok, chains, appliedChainIds, refusal? }` plus the
flow's own extras. The other vocabulary differences the survey lists (`continue`/`submit`/`start`, the names of
working and waiting steps) are left: they name different user actions, and renaming them would be churn in every
view for no shared rendering.

### D9. B11 and B17: the provider submits through its bundler client

`createWalletApiInjection.submitUserOperation` is the only product caller of `POST /v1/userops`. It is removed
with the hook, so the provider always calls `sendUserOperation` on its bundler client, which wallet-kit already
points at `/v1/bundler/<chainId>` with the session fetch.

Two differences between the doors are handled:

- The relay answers refusals as HTTP 200 JSON-RPC errors (`-32020` policy, `-32021` rate limit, `-32022` duplicate,
  `-32023` unavailable). wallet-kit's `failureCode` reads the HTTP status today. It gains the mapping from these
  codes, so the UI gets the same failure codes as before.
- The removed hook resolved fees before `prepareUserOperation`. The no-hook path relies on the bundler client's
  `estimateFeesPerGas`, which wallet-kit always sets. `createGianoProvider` now requires fee estimation to be
  available (the `estimateFeesPerGas` option or the bundler client's own) and fails at construction otherwise, which
  keeps WK-04.

`gianoClient` has no user and goes. From the injection go `onCredentialKey` (a no-op), `decodeUserId` (no caller),
`getNameForWallet` (the kit never enables it), `submitUserOperation`, `setConnectChoice`, and the address return of
`onCredentialCreated` with the branch that reads it. `encodeUserId` stays; the kit calls it.

### D10. B17: where each route names its chain

Each route keeps the place it uses today and loses the "implied when one chain" rule: relays and platform routes
in the path, admin and `tx-mappings` routes in `?chainId=`. `requireChain` stops reading `body.params[2]` and stops
consulting `registry.sole`. `/v1/paymaster` keeps reading its ERC-7677 chain parameter, which the standard defines.
`/v1/version` keeps its top-level `chainId` (null with several chains): it describes the deployment and is not a
chain-scoped request.

The developer confirmed reversing MC-53 and Q2. The prose specs are edited to say so, with the old text replaced,
not annotated.

### D11. B16: per component

- wallet-api: `singleChain()` and the exclusion checks go; D2's refusal replaces them. `USEROP_ALLOWED_TARGETS`
  and `USEROP_ALLOWED_PAYMASTERS` existed only for the shorthand and go with it; the cap variables apply to all
  chains and stay. The test harness (`test/setup.ts`) builds a one-entry `GIANO_CHAINS`.
- wallet-kit: `loadWalletConfig` accepts `{ chains: [...] }` only. wallet-web keeps one config template and its
  dev `public/config.json` becomes a one-entry list.
- Console: the entrypoint reads `GIANO_DEPLOYMENTS` only; `src/config.ts` loses its single shape.
- wallet-byo: `CHAINS` only. The demo: `GIANO_CHAINS` only.
- Compose: `docker-compose.reference.yml`, `docker-compose.chain.yml` and `docker-compose.infrastructure.aws.yml`
  build the documents from their existing shell inputs (`CHAIN_ID`, `RPC_URL`, ... stay as compose interpolation
  inputs of those files; they are no longer container variables).
- Helm: `config.chains` is required and the scalar values are removed; the templates fail with a message when a
  removed value is set. The deployer job takes its chain from the first entry or from `deployer.chainId`.
- Terraform already passes documents. Only comments change.

`provision-sponsorship.ts` and `verify-authorisation.ts` read their own `CHAIN_ID`; that is the script's input and
stays.

The spa-parity fixtures are regenerated by `collect-envs.mjs`. They have drifted from the generator, so the
regeneration is its own commit before the B16 commit, and the parity test joins `ci.yml` and `ci-local.jobs.mjs`
(nothing runs it today). Goldens for the changed behaviour are rendered with the new entrypoints, since
`capture-golden.mjs` defaults to the entrypoint of `main`.

### D12. B12: tell "no roster" from "read failed"

`hasOnChainRoster()` catches every error today, so the condition the survey proposes would still hide a transport
failure. It returns `false` only for a contract revert or empty return data (the function does not exist on an old
implementation) and rethrows anything else. `listTenants` uses it. The doctor's copy of the same catch
(`scripts/doctor/paymaster.ts`) gets the same rule.

### D13. B13: a flag table per program

`cli/args.ts` is shared with `demo/cli.ts`, which has its own flags. The parser takes the table of known flags from
its caller, and each program passes its own. Boolean flags stop swallowing the next token. The 115 snapshot tests
are updated with `vitest -u` only after each changed snapshot has been read against the intended new output; about
30 tests change by design, and the remaining snapshots must not move.

### D14. B15: profiles and chains without one

`deploy/chains/` has profiles for three chains. Local chains, the test chain and `doctor wallet` have none. With a
profile, the chain id comes from it and the tool refuses an RPC that answers another id. Without one, `--chain-id`
stays, as today, and `--network` stays as the network class. So `contract-deployment`'s `--network` requirements do
not change.

### D15. CON-4: keep the output, drop the dependency

No test compares the doctor's output, and three things differ between the libraries: ethers prints `1.0` where
viem prints `1`, ethers accepts a key without `0x`, and viem's error text is multi-line. The port keeps the output
with a local formatter that pads a whole number with `.0`, normalises keys by adding `0x`, and takes the first line
of an error. The proof is the before-and-after diff the survey asked for: the doctor's and the provisioner's output
on the e2e devnet, old against new, for every subcommand.

`deploy/contracts/provision-paymaster.sh` runs `node -e "require('ethers')"` to derive an address. That line moves
to viem in the same commit, or the script breaks when the dependency goes. `deploy/signed-rpc.ts` loses its ethers
half.

### D16. The remaining non-breaking parts

- API-3: `RuleWriteError` and the route-local refusal classes become `ApiError` subclasses with `detail`; the
  hand-built `reply.code().send()` refusals throw instead. Bodies stay byte-identical, including the extra fields
  (`issues`, `currentVersion`, `fields`, ...). `health.ts` answers another shape and is left.
- API-6: `services/leader-lock.ts` takes the lock code out of the watcher. The lock key
  `giano.paymaster.watcher.<chainId>` must not change, or an old and a new replica would both ingest during a
  rolling deploy. The late-result guard (comparing the lock connection) moves with it as a token.
- API-7: a vitest `globalSetup` starts one container and migrates a template database; each file gets a database
  cloned from it. `stopPostgres` and the lock test act on the whole cluster today and are scoped to their database.
  `migrations.test.ts` needs empty databases and creates its own inside the shared container.
- SDK-3: see the `sdk-public-surface` delta. The injection's plain `Error`s for no-session and session-replaced get
  codes, which fixes the comparison in the management controller that can never be true today.
- KIT-7, PAY-6, REPO-3, REPO-4: as the survey proposes. REPO-3 keeps the two callers' different handling of an
  empty answer as an option of the shared function. REPO-4 moves the pin to `e2e/devnet/lib.mjs`, points the
  stale-pins entry at it, and adds an entry for the `FOUNDRY` pin in `ci-local.jobs.mjs`, which nothing checks today.

### D17. One major changeset, and the pending minors

One `major` changeset for the fixed group describes the breaks per package. The five pending changesets of #496
(minor and patch) stay as they are; they merge into the same 10.0.0 release.

## Risks / Trade-offs

- [A tenant's own wallet on the 9.x kit gets 404 on submission from the upgraded wallet-api] → Stated in the PR
  description and the release notes; the upgrade guide says to rebuild the wallet on the new kit first. No tenant
  with its own wallet is known in this repository.
- [Sponsorship rules reverted by an old replica during the rolling deploy] → D3: no rule writes during the deploy;
  stated in the PR description and the merge-danger assessment.
- [A self-hosted deployment on the scalar shorthand does not start] → D2's refusals name each replacement; the
  reference compose file and the Helm chart are migrated; the upgrade guide gets a section.
- [Dashboards keyed on a tenant UUID label stop matching] → None are in the repository. The release notes name the
  three metrics.
- [The split host handlers are security-sensitive] → The screen check is synchronous; the existing dispatch-timing
  test from #496 must pass unchanged.
- [Snapshot churn hides an unintended CLI change] → D13: snapshots are reviewed entry by entry, and the count of
  changed entries is reported in the PR.
- [The diff is large and stacked on an unmerged PR] → One commit per item; if #496 changes, the stack is rebased
  with `gh stack rebase`, never merged from main.
- [The e2e demo leg runs a 9.8.0 connector against the new wallet] → D5 and D6 keep that pairing working; the leg
  is the test of it.

## Migration Plan

1. Merge #496, then this PR (merge commits, bottom-up with `gh stack merge`).
2. The release PR publishes 10.0.0 of the fixed group.
3. Deploy in the documented order: wallet-api with the wallet origin, then dApps on the new connector. Do not write
   sponsorship rules while wallet-api is rolling.
4. Follow-up PR: bump the demo to the published 10.0.0 and move its source and its spec to the `giano_*` names.

Rollback: before any sponsorship rule is written on the new release, redeploy the previous images. After that,
rolling back wallet-api reverts rule changes (D3), so fix forward.

## Open Questions

- The exact curated export lists (B2) are computed when the other items are done; the starting point is the names
  the workspace uses plus the documented integrator API. A name that an external integrator needs and the list
  misses can be added in a minor.
- Whether a later release deletes the stored `allowlist` key (D3). It changes nothing in this change.
