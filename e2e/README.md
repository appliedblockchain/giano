# Giano E2E — the two-tenant demo, and how it is addressed

This package is both the end-to-end test suite and the demo people click through. It runs two
tenants against one shared backend, over four browser origins:

| Origin | Tenant | Served by |
| --- | --- | --- |
| http://app.localhost | `stock` | dApp fixture, `dapp/` (thin SDK only) |
| http://wallet.localhost | `stock` | Giano's stock `wallet-web` container |
| http://app-byo.localhost | `byo` | the same dApp fixture, pointed at the other wallet |
| http://wallet-byo.localhost | `byo` | tenant-built wallet fixture, `wallet-byo/` |

Plus the service endpoints, useful when poking at the stack by hand:

| Origin | What |
| --- | --- |
| http://api.localhost | `wallet-api` — public + admin |
| http://rpc.localhost | anvil devnet JSON-RPC (chain A, 31337) |
| http://bundler.localhost | giano-bundler, every chain (`POST /31337`, `POST /31338`, `POST /31339`) |
| http://rpc-b.localhost | anvil devnet JSON-RPC (chain B, 31338) |
| http://rpc-sd.localhost | Silent Data's gateway (`sd-gateway`) in front of chain SD, 31339 |
| http://rpc-sd-node.localhost | the node behind the gateway (`anvil-sd`), for checks that must bypass the gateway |
| http://paymaster.localhost | paymaster admin console — tenant balances, treasury, roles, health |

## Three chains, by default

The stack runs **three chains** — chain A (`31337`), chain B (`31338`) and chain SD (`31339`,
"Devnet SD (Silent Data)") — with the same canonical contracts at the same addresses on each, so
multi-chain behaviour is exercised rather than reasoned about (MC-116–MC-118). Each anvil loads
its own baked state from the same generator, and every chain is provisioned identically for
sponsorship at bring-up (`devnet/provision-sponsorship.mjs`, one explicit PUT per tenant per
chain). One wallet-api, one wallet origin, one Postgres, three chains.

One giano-bundler serves every chain, reading the same chain document as wallet-api. Run
`pnpm test:demo` to exercise
the reference demo's transactions, token calls, signatures, raw user operations, authenticated
reads and refusal paths on this stack, and the private token on Devnet SD.

To update the baked paymaster implementation while keeping its proxy and funded tenants,
run `pnpm devnet:upgrade:paymaster:all` in this package. For each chain (`state.json` for
31337, `state-31338.json` for 31338, `state-31339.json` for 31339) it loads the committed fixture
into a fresh pinned Anvil on port 18545, performs the UUPS upgrade while preserving the signer
allowlist, and saves the upgraded fixture. `devnet:upgrade:paymaster:sd` upgrades 31339 alone.
Restart every Anvil container and wallet-api
afterwards so they load the new state. The bundler needs no restart: it deploys nothing.

The dApp fixture holds two thin-SDK providers over the same wallet origin, one per chain
(`#send-chain-b` and friends), and reports the chain and the account of every send in its output,
so tests assert both directly. The same passkey produces the **same account address on both
chains** — the property `tests/multichain.spec.ts` exists to verify.

To run the stack with a **single chain** (the self-hosted profile, MC-88): comment out the
`anvil-b`, `anvil-sd` and `sd-gateway` services in `deploy/docker-compose.e2e.yml`, and remove
the `depends_on` entries that name them: `anvil-b` and `sd-gateway` in the bundler, and
`sd-gateway` in wallet-api and paymaster-admin. Compose refuses a dependency on a service that is
not defined. Drop every entry but 31337 from the shared `x-giano-chains` list (wallet-api and the
bundler), from wallet-web's `GIANO_CHAINS` and from paymaster-admin's `GIANO_DEPLOYMENTS`, and set
`SPONSOR_CHAIN_IDS=31337` on both the `sponsorship-provisioner` and the `tx-mapping-provisioner`.
The BYO wallet fixture runs on the host and serves 31337, 31338 and 31339 by default, so start it
with `CHAIN_B_ID=""` (Devnet A only) or with
`CHAINS='[{"chainId":31337,"name":"Devnet A"}]'`.
The single-chain wallet flows pass unmodified against the three-chain stack, so this is only
needed when specifically exercising the single-chain shape.

To regenerate the baked state with the pinned anvil: `pnpm -F @appliedblockchain/giano-e2e
devnet:generate` (chain A; also writes `devnet/addresses.json`). `devnet:generate:b` produces a
`state-31338.json` and `devnet:generate:sd` a `state-31339.json`. Each asserts its addresses are
identical to chain A's — a divergent state is refused rather than committed (MC-119).
`devnet:generate:all` runs all three. `addresses.json` records every canonical address, including
the private test token `privateTestErc20` (`GianoTestPrivateErc20`), which every local chain
carries at the same address.

### A third chain: Devnet SD (31339)

Chain 31339, "Devnet SD (Silent Data)", is an anvil node with its own baked state,
`devnet/state-31339.json`, from the same generator as the other two. It exists for Silent Data's
private token: anvil answers every read, so privacy holds only when Silent Data's RPC gateway sits
in front of the node. The gateway is the published package
`@appliedblockchain/silentdatarollup-custom-rpc`, pinned in `services/silent-data-gateway` and
built into a local-only image (its `README.md` explains the image, its environment and how to
upgrade the pin). The gateway refuses `eth_getStorageAt` and every `anvil_*` method, which the
tests and the demo's "fund from devnet" control use on 31337 and 31338. So the gateway sits only
in front of this third chain, and Devnet A and B stay plain anvil.

Both compose files run it as two services: `anvil-sd`, the node, on host port 8547
(`rpc-sd-node.localhost`), and `sd-gateway`, the gateway, on host port 8548
(`rpc-sd.localhost`). Every component reaches 31339 through the gateway: wallet-api, the bundler
and the paymaster console at `sd-gateway:8545`, the wallets through wallet-api's relays, and the
demo dApp at `rpc-sd.localhost`. The chain's entry in `GIANO_CHAINS` sets
`bundler.stateOverride: false`, because the gateway refuses `eth_call` state overrides, as the AWS
dev environment does for iron-kestrel. The gateway also refuses `eth_getStorageAt`, so wallet-api
logs that it read the paymaster implementation from `Upgraded` logs. That warning is expected.
Only the state generator, `cast` and checks that the gateway enforces privacy use the node
directly. The sponsorship rules of both tenants on 31339 allow-list the private test token, and
the demo dApp lists 31339 with that token as its `privateToken`, so the private token section
shows only on this chain.

`tests/demo/demo-private-token.spec.ts` tests this chain. It runs only with `DEMO=1`
(`pnpm test:demo`), like every spec under `tests/demo/`.

- **The gateway check** runs first, with no browser. It sends the same unsigned `balanceOf` call,
  with `from` set to the holder, to the gateway (`rpc-sd.localhost`) and to the node
  (`rpc-sd-node`). The node answers. The gateway replaces `from`, so the private token refuses the
  read (`UCEFUnauthorizedBalanceAccess`). The check also sends `eth_getStorageAt`: the node
  answers and the gateway refuses the method. If `rpc-sd` reaches the node and not the gateway,
  this test fails, and its message names the gateway. The flows below would then prove nothing
  private, because the node answers every read.
- **The flow** runs once for tenant `stock` (`http://demo.localhost`, wallet-web) and once for
  tenant `byo` (`http://demo-byo.localhost`, the BYO wallet fixture). On Devnet SD, it checks the
  undeployed-wallet message, mints, approves the read delegate, reads the balance with a
  signature, transfers, and opens the outsider view: the unsigned read and the read of another
  account are refused, and the transfer's bundle transaction is hidden. Then it checks that
  wallet-api settled both user operations on 31339 and debited the tenant by their total.

Each run uses a new passkey, so a new wallet: the spec does not need a fresh chain.

Sponsorship is not the only thing provisioned at bring-up. `tx-mapping-provisioner`
(`devnet/provision-tx-mappings.mjs`) publishes the demo ERC-20's **ERC-7730 transaction-display
mapping** for both tenants on every chain, through the same admin API a real tenant would use, so
a token transfer reviewed in the wallet reads "Send demo tokens" with a scaled amount and a named
recipient rather than raw calldata. Like the sponsorship rules it lives in Postgres rather than in
the baked devnet state — a `down -v` drops it, and bringing the stack back up puts it back.
`wallet-web` waits on it, so `up --wait` cannot return before the mappings are in.

The paymaster console is the operator's side of the same sponsorship the dApps are using: open it
next to http://app.localhost and a sponsored send shows up as a falling tenant balance and a new
row under **History**. Its Paymaster view reads everything straight from the chain, so it needs no
login and works read-only with no wallet connected. Its **Platform** area (tenants and platform admins)
needs a wallet sign-in: the stack's `init` service bootstraps anvil accounts 3 (`admin-e2e`) and 0
(`admin-console`) as platform admins for the `e2e` environment
(`services/wallet-api/src/environments.ts`), into an empty `platform_admins` table only.

Every private key, account and fixed address this stack uses is catalogued in
[`docs/E2E-DEV-KEYS.md`](../docs/E2E-DEV-KEYS.md) — all of them public anvil test values, none of
them safe on a network that holds value.

None of them carries a port. That is what this document is about.

## Why names instead of ports

The demo used to speak in ports — `http://app.localhost:4400` talking to
`http://wallet.localhost:8081`, with 8080, 8545 and 4337 threaded through the tenant config, the
fixtures, the tests, CI and four documents. Every one of those was a place a port could go stale,
and none of them told you anything: `:8081` is not a fact about the wallet, it is a fact about
which container happened to publish which port.

[portless](https://github.com/vercel-labs/portless) is a local reverse proxy that maps
`<name>.localhost` to a loopback port, so the demo can say what it means.

## How it fits together

```
browser                    docker                     host
http://app.localhost  ──▶  portless-port80  ──▶  portless proxy  ──▶  127.0.0.1:4400
        :80                (socat, :80)             (:1355)           (dApp fixture)
                                                         │
                                                         ├──▶  127.0.0.1:8081  (wallet-web container)
                                                         ├──▶  127.0.0.1:8080  (wallet-api container)
                                                         └──▶  ...
```

Two things are worth understanding about that chain.

**Nothing runs as root.** A URL with no port *is* port 80, and macOS and Linux reserve ports below
1024 for root — so the usual price of a port-free URL is `sudo portless proxy start`. Docker can
pay it instead: it already binds this stack's host ports through its own privileged helper, so the
`portless-port80` service holds port 80 and relays every connection to portless, which listens
unprivileged on 1355. `/etc/hosts` is left alone too, since portless only syncs it when it can
write it, and an unprivileged proxy cannot.

**The `Host` header survives.** It has to: portless routes on it, and `wallet-api` resolves tenants
by it (a tenant's RP ID *is* its wallet origin's host). A TCP relay has no opinion about headers,
and portless forwards the original `Host` untouched, so tenant resolution works the same through
the proxy as it did on a direct port.

## Running it

```sh
# from the repo root — --profile portless is what adds the port-80 relay
docker compose --profile portless -f deploy/docker-compose.e2e.yml up --build -d --wait

# register the names, start the proxy if needed, and wait until they answer
pnpm -F @appliedblockchain/giano-e2e portless:up

# the three host-side fixtures (one terminal each)
pnpm -F @appliedblockchain/giano-e2e dapp
pnpm -F @appliedblockchain/giano-e2e wallet-byo
DAPP_PORT=4401 WALLET_URL=http://wallet-byo.localhost pnpm -F @appliedblockchain/giano-e2e dapp
```

Then open **http://app.localhost**. Use Chrome or Firefox: both treat `http://*.localhost` as a
secure context, which is what lets passkeys work (see [HTTP, not HTTPS](#http-not-https)).

`pnpm test` needs none of this ceremony — Playwright's `globalSetup` does the registration itself
and starts the fixtures — but the compose stack and the port-80 relay must already be up.

### Scripts

| Script | Does |
| --- | --- |
| `portless:up` | registers the routes, starts the proxy if it is not running, waits for the names to answer |
| `portless:routes` | registers the routes only — no proxy, no waiting (what CI runs before its own health checks) |
| `portless:port80` | brings up the `portless-port80` relay on its own |
| `portless:proxy` | runs the proxy on port 80 directly; needs `sudo`, and then the relay is unnecessary |
| `portless:down` | removes the routes and stops the proxy |
| `test:demo` | reference dApp operations on Devnet A and B, signing, raw user operations, failure cases, adapters and ledger export on `http://demo.localhost`, and the private token on Devnet SD for both tenants (`http://demo.localhost` and `http://demo-byo.localhost`); `DEMO=1` adds the project and starts the demo's two dev servers, `dev:stock` and `dev:byo` (`tests/demo/`) |
| `portless:list` | shows the active routes |
| `storybook` | photographs the stock wallet's screens and builds the storybook's page; see [The wallet storybook](#the-wallet-storybook) |
| `storybook:capture`, `storybook:build` | the two halves of `storybook` |
| `smoke` | smoke test of a **deployed** environment through its reference dApp; see below |

## Smoke test of a deployed environment

`smoke` checks a running deployment from the outside, the way a user meets it. It needs no stack on
this machine and no secret: the target is the URL of a deployed reference dApp, and everything else
comes from that dApp's `/config.js` (its wallet origin, its chains, their RPC and default token).

```sh
pnpm -F @appliedblockchain/giano-e2e smoke --target https://example.dev.giano.appliedblockchain.dev
pnpm -F @appliedblockchain/giano-e2e smoke --target <dApp URL> --target <dApp URL> [--chain <chainId>]… [--headed]
```

For each target, on each chain (or only the `--chain` ones), with a Chromium virtual authenticator:

1. Creates a passkey account (the first chain connects from the header, later chains through the
   chain card, with the same passkey).
2. Sends one sponsored transaction: a mint of the chain's default token, or a 0 ETH send to self
   where the dApp has no default token (stg and prd carry no test token).
3. Waits for the dApp's ledger entry to confirm, then checks on chain, through the dApp's RPC,
   that the account has code and the transaction succeeded with a non-zero paymaster.
4. Checks the account address is the same on every chain.

It prints one line per chain with the account, the user-operation and transaction hashes, the
paymaster and an explorer link. Both wallet UIs work: the stock wallet and the BYO fixture.

Each run creates a user on the target tenant, which needs open registration, and spends a little of
its sponsorship balance. It refuses a chain that is not a known testnet unless `--allow-production`
is given: every viem entry for that chain ID must be a testnet. A target on `localhost` or
`*.localhost` counts as a local stack, whose devnets viem does not list as testnets, so it runs there
without the flag. A chain viem does not list at all, such as Silent Data's iron-kestrel (19874), is
refused too: pick the others with `--chain`, or pass the flag. On a chain the watcher is still
catching up on, run it after the lag is down: settlement waits for the watcher.

What a pass shows depends on the path it took. With a default token, the mint goes through the
tenant's allowlist, so a pass also shows the sponsorship rules allow that token. Without one (stg,
prd), the 0 ETH send to self is sponsored as wallet management, under platform policy. It needs no
rule for any contract, so a pass says nothing about the tenant's allowlist. It still needs the
tenant set up for sponsorship on that chain: sponsorship switched on, and at least one active rule,
for any contract. A tenant without both gets `no-sponsorship-config` or `sponsorship-disabled`. That
path has not yet run against a deployment: dev has a default token on both chains.

## Where the names live

[`origins.mjs`](./origins.mjs) is the single source of truth — the name/port table, and the
`ORIGINS` map built from it. Everything reads from there:

- the fixtures (`dapp/serve.mjs`, `wallet-byo/serve.mjs`), for what they listen on and what they
  bake into their bundles;
- [`playwright.config.ts`](./playwright.config.ts), for `baseURL` and the `webServer` entries;
- the tests, via `tests/helpers.ts`;
- and, by hand rather than by import, the tenant fixtures (`TENANT_FIXTURES` on the `init` service)
  in `deploy/docker-compose.e2e.yml`.

That last one is the seam to watch: compose is YAML and cannot import a module, so the origins in
`TENANT_FIXTURES` have to be kept in step with `origins.mjs` by hand (`tenant-fixtures.test.mjs`
checks the dApp origins). The stock wallet reads its dApp allowlist and RP ID from the `stock`
fixture, through wallet-api. Fixtures only ever create a tenant, so a
changed fixture takes effect after `docker compose … down -v`, not on a restart.

### Adding or renaming a name

Add a row to `ROUTES` in `origins.mjs` and it is registered on the next `portless:up`. Renaming is
the same edit — with one caveat: `wallet` and `wallet-byo` are also **WebAuthn RP IDs**, because a
tenant's RP ID must equal its wallet origin's host. Renaming those two means updating `TENANT_FIXTURES`
in the compose file to match, and existing passkeys minted under the old RP ID
will not be offered for the new one.

Route names live in portless's machine-global namespace, so `app` and `api` are shared with every
other portless project on the machine. `portless alias` reports a conflict rather than silently
stealing a name; renaming in `origins.mjs` is the fix.

## HTTP, not HTTPS

portless defaults to HTTPS on 443 with a locally-generated CA. This demo deliberately uses plain
HTTP, because `http://*.localhost` is *already* a secure context in Chrome and Firefox: WebAuthn,
`crypto.subtle` and the popup flow behave exactly as they would over TLS. Nothing here depends on
the difference — there are no cookies anywhere in the stack, so there is no `Secure` or
`SameSite=None` behaviour that HTTP would mask; sessions live in `localStorage`.

What HTTPS *would* cost is a locally-minted root CA marked trusted in the developer's keychain, and
on CI a `certutil` install into Chromium's NSS store (Playwright's Chromium on Linux does not read
the system trust store). The fallback for that — `ignoreHTTPSErrors` — is the one option to avoid:
a cert-error origin is exactly where Chrome gets fussy about WebAuthn, which is what this suite
exists to test. So: HTTP, and the port is gone anyway.

## CI

CI takes the sudo route instead of the relay: on a throwaway runner sudo is free, and one less
moving part is worth more than symmetry with local dev. `.github/actions/e2e-stack`, which `e2e.yml`
and `storybook.yml` both start the stack with, registers the routes unprivileged, then starts the proxy on port 80 under sudo — which also means the root proxy
syncs `/etc/hosts`, removing any doubt about `*.localhost` resolution on Linux. That is why the CI
compose step does **not** pass `--profile portless`: the relay would only fight the proxy for the
port.

CI runs Node 24, because portless requires it.

### Why CI installs Chromium without `--with-deps`

`.github/actions/e2e-stack` runs `playwright install chromium`, not
`playwright install --with-deps chromium`. `--with-deps` also runs `apt-get install` for the system
packages Chromium uses. The `ubuntu-26.04` runner image already has the libraries Chromium needs to
start. What `--with-deps` added on top was nine font packages (CJK, Thai, Cyrillic and Unicode
coverage, such as `fonts-ipafont-gothic` and `fonts-wqy-zenhei`). The suite does not use them: it
has no screenshot or visual assertions, so a missing glyph cannot fail a test. The storybook's
screenshots are taken with the same fonts, and the wallet's text is English.

### Every test must pass on its own

CI runs the suite as three jobs, each on its own stack: the main suite in two halves
(`pnpm test --fully-parallel --shard=1/2` and `2/2`), and `pnpm test:demo`. `--fully-parallel`
makes `--shard` split by single test, not by spec file. So the point where the suite splits moves
every time someone adds a test, and two tests in the same file can run in different jobs.

A test must therefore pass without data that an earlier test in its file created. If a test does
need an earlier one, put them in a serial block, as `timelock-console.spec.ts` does with
`test.describe.configure({ mode: "serial" })`. Playwright always keeps a serial block in one job.

To run one half locally as CI does, start from a fresh stack (`docker compose … down -v`, then up
again) and run `pnpm test --fully-parallel --shard=2/2`. A test that fails there but passes in a
full run depends on a test from the first half.

## The wallet storybook

A public page with every screen of the stock wallet popup, in light and dark, and the steps that lead
to each. `.github/workflows/storybook.yml` photographs the running wallet and publishes the page on
GitHub Pages when a merge to `main` touches the wallet UI or what it is built from. Screenshots are
never committed, and no screenshot is taken on a pull request.

The page is built from `storybook/flows/`, one script per user story:

- **`screens`**: each box, with its title and description. `app` is the application's side, with no
  screenshot. `simulated` says which condition the script creates from outside the wallet, for a screen
  a normal run cannot reach. `unreachable` says why nothing outside the wallet reaches it.
- **`arrows`**: from, to, and the button or condition between them. A fourth value, `"other-device"`,
  draws an arrow between two devices, dashed.
- **`scenarios`**: drive the popup as a user would and call `shot("<screen>", popup)`. Each starts from
  nothing, so one that breaks costs only its own screens: the page shows them as "Not captured in this
  build".

The place of each box is computed. Set `column` or `row` on a screen when the result is hard to read.
A new lane is listed in `flows/index.ts`. Steps that several lanes take are in `storybook/steps.ts`,
and the conditions they force in `storybook/conditions.ts`.

Each view of `services/wallet-web/src/views` has its screens in these scripts:

| Flow script | Lanes | Views |
| --- | --- | --- |
| `connect.ts` | Connect | `Connect`, `AccountMismatch`, `ConnectRefused`, `PasskeyCreated`, `PasskeyDeviceGuidance`, `account-label` |
| `transaction.ts` | Approve a transaction | `ReviewTransaction`, `sponsorship-copy`, `SelfCallBlocked` |
| `signature.ts` | Sign a message; Signature warnings | `SignMessage`, `SelfCallBlocked` |
| `manage.ts` | Manage the account | `Manage`, `service-error` |
| `add-owner.ts` | Add a passkey on this device; Add an external address | `manage/AddFlow`, `manage/AddressFlow`, `manage/shared` |
| `second-device.ts` | Add a passkey on another device | `manage/AddFlow`, `manage/ClaimFlow` |
| `remove-owner.ts` | Remove a passkey or an address | `manage/RemoveFlow` |
| `repair-owners.ts` | Repair owners that differ | `manage/RepairFlow`, and the difference shown in `Manage` |
| `member-invite.ts` | Invite a member; Approve a member | `InviteMember`, `manage/JoinFlow`, `manage/InviteFlow`, `manage/PendingMemberRow`, `ReviewPendingMembers` |

`App` and `manage/FlowView` only choose which view to show. `App` also has the "Follow your browser's
passkey prompt" screen, which is in the Connect, transaction and signature lanes.

**On a pull request**, CI's `storybook-policy` job (`scripts/check-storybook.mjs`) fails when
`services/wallet-web/src` or its `index.html` changes and no file in `storybook/flows/` does. When the
screens and the steps between them stay the same, a commit says so in its last paragraph instead:

```
Storybook-Unchanged: wording only, same screens
```

`AGENTS.md` says when that is right. The check compares file names, so it cannot tell whether the new
screen is really there: look at the page.

To see it locally, with the stack up ([Running it](#running-it)) and the packages built:

```sh
pnpm -F @appliedblockchain/giano-e2e storybook
open e2e/storybook/.out/site/index.html
```

`storybook:capture -g "<lane title>"` captures one lane, and removes the pictures of the others.

## Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| `Nothing is serving the demo's names on port 80` | the relay is not up — `pnpm -F @appliedblockchain/giano-e2e portless:port80` (or take the sudo route) |
| Every name returns a portless **404** page | routes are not registered — `pnpm -F @appliedblockchain/giano-e2e portless:up`; check with `portless:list` |
| A name returns **502** | the route is registered but nothing is listening behind it: the compose stack is down, or that host fixture is not running |
| `EADDRINUSE` on the relay | something else already holds port 80 |
| `portless alias` reports a route conflict | another portless project has claimed that name — rename the route in `origins.mjs` |
| Names resolve but hit the wrong app | a stale route from an earlier layout — `portless:down`, then `portless:up` |
| Suite reuses a stale fixture | `webServer` has `reuseExistingServer: true`; kill whatever is on 4400/4401/8082 and re-run |
| dApp rejected as an unknown origin | the tenant fixtures still allow-list a ported origin — the origins in `deploy/docker-compose.e2e.yml` must match `origins.mjs`, and a changed fixture needs `down -v` |
| Passkey prompt never appears in a real browser | not a portless problem: use Chrome or Firefox, which treat `http://*.localhost` as a secure context |

`portless doctor` checks the proxy, the routes, DNS resolution and CA trust in one go, and is the
right first command when the names misbehave.

## The suite itself

```sh
pnpm -F @appliedblockchain/giano-e2e exec playwright install chromium
pnpm -F @appliedblockchain/giano-e2e test
```

98 tests across 12 spec files: the stock and BYO wallet flows, tenant isolation (distinct
RP IDs, cross-tenant token rejection, Host-scoped `/.well-known/webauthn`), gas sponsorship
(accounting, pre-approval refusals, invariants), multichain identity, passkey and owner management,
and account claims. The opt-in demo project adds six tests. Each test must pass on its own: see
[Every test must pass on its own](#every-test-must-pass-on-its-own). WebAuthn uses the CDP virtual authenticator on the
popup page, so the suite is Chromium-only and never prompts for a real passkey.
