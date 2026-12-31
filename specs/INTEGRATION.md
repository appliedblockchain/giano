# Integrating Giano

> This is the concise ops runbook. For a full, self-contained walkthrough (connector integration,
> new-chain stand-up, the `giano-doctor` verification CLI, and a production checklist) see
> [`DEVELOPER-GUIDE.md`](./DEVELOPER-GUIDE.md).

Giano ships as versioned artifacts deployed into a stack you (or your operator) run. The
backend is **multi-tenant**: one `giano-wallet-api` (+ Postgres + bundler) serves one or
many client projects, each as a tenant that Giano's platform admins create in the paymaster
console's Platform area. A complete
integration is:

1. A **tenant-owned wallet origin** (`wallet.yourapp.com`) serving a Wallet Origin app —
   `giano-wallet-web`, or a UI you built yourself (reference: `e2e/wallet-byo/`) —
   fronting the wallet-api.
2. Your dApp depending only on the connector, `@appliedblockchain/giano-connector`, and the
   wallet URL.

Your dApp bundle contains no WebAuthn, credential, signing or bundler code — all wallet
trust lives on the wallet origin. Tenant isolation is anchored in the browser itself:
each tenant's wallet host is its own WebAuthn Relying Party, so passkeys cannot cross
tenants, and wallet-api tenant-scopes everything beneath that.

## 1. DNS & TLS

- Give each tenant's wallet its own host: `wallet.yourapp.com`. This host is the tenant's
  WebAuthn **Relying Party ID** and is **irreversible** — passkeys bind to it. Choose it
  before going to production; it must match the tenant's `walletOrigin`.
- Terminate TLS at your ingress/proxy in front of the Wallet Origin app (the wallet-web container
  listens on `:8080`). WebAuthn requires a secure context.
- The dApp lives on a separate origin (`app.yourapp.com`); the two communicate only via
  the popup postMessage transport.
- Serving many tenants from one instance means one DNS record + TLS certificate + edge
  route **per tenant domain**, provisioned as part of onboarding that tenant. That cost is
  linear in tenants and unavoidable: the wallet host *is* the tenant's RP ID, so tenants
  cannot share one.

## 2. Proxy rules (handled by the wallet-web image)

`giano-wallet-web`'s nginx already:

- serves the SPA and `GET /config.json` (runtime config, injected at container start);
- proxies `/api/*` → `giano-wallet-api` (same-origin: no CORS, no third-party cookies);
- proxies `GET /.well-known/webauthn` → wallet-api (Related Origin Requests);
- has **no** node or bundler proxy: chain reads go to wallet-api's `/api/v1/rpc/<chainId>` relay
  and the bundler client to `/api/v1/bundler/<chainId>`, both over the same `/api` proxy — so
  neither a node URL nor a bundler is ever reachable from a browser;
- sets `frame-ancestors 'none'` + `X-Frame-Options: DENY` (popup-only) and a same-origin-only CSP.
  The transport host enforces the same model itself: it does not start when the wallet is framed,
  and it accepts the handshake only from the window that opened the popup.

**Bring-your-own-UI tenants must reproduce this serving contract** in their own edge/proxy.
Two headers are load-bearing for tenant resolution: forward `Origin` untouched (ceremony
requests resolve their tenant by it) and preserve the browser's `Host` on
`/.well-known/webauthn` (resolved by Host). The frame headers are part of the contract too:
`X-Frame-Options: DENY`, a `Content-Security-Policy` with `frame-ancestors 'none'`,
`X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer` on the page and every file
it loads, and no `Cross-Origin-Opener-Policy` (the popup needs `window.opener`). Reference proxy:
`e2e/wallet-byo/serve.mjs`, with the headers in `e2e/wallet-byo/headers.mjs`.

**A wallet's own consent screens must cover every request the kit raises, and fail closed.** The
reference view (`e2e/wallet-byo/src/views.ts`) has one screen per `kind` and, for `sign`, per
method (a message, typed data, a user operation with its calls and its fee, an authenticated
read), and gives any request it does not know a screen with no approve control. A view that
falls back to one generic "signature" screen shows raw JSON, or nothing, above a live button.

### COOP caveat (dApp side)

Do **not** send `Cross-Origin-Opener-Policy: same-origin` from the dApp — it severs
`window.opener` and the wallet handshake times out. Use `same-origin-allow-popups` (or no
COOP header). Call `connect()` from a user gesture so the popup is not blocked.

## 3. Environment per container

- **wallet-api** — see `services/wallet-api/README.md` and
  `deploy/docker-compose.reference.yml` for the full env matrix. Key values: `DATABASE_URL`,
  `CHAIN_ID`/`RPC_URL`/`BUNDLER_URL`, Relay Policy defaults, and `GIANO_ENVIRONMENT` — which
  entry of `services/wallet-api/src/environments.ts` this deployment is: the console host its
  platform admins sign in for and its bootstrap platform admins (§6). The client-run `reference` environment
  has no console host, so it registers no platform route, unless you run your own console:
  `GIANO_CONSOLE_DOMAIN` (its hostname, which becomes the sign-in domain) and
  `GIANO_BOOTSTRAP_ADMINS` (comma-separated addresses), on both wallet-api and the init step. Any
  other environment refuses them. Neither tenants nor platform admins are configuration: both are
  rows. For a production class with a local sponsorship key inside a measured TEE, see
  `GIANO_KEY_CUSTODY` in the sponsorship variables of `specs/DEVELOPER-GUIDE.md`.
- **wallet-web** — `GIANO_CHAIN_ID`, `GIANO_WALLET_API_UPSTREAM`,
  `GIANO_FACTORY_ADDRESS`/`GIANO_PAYMASTER_ADDRESS` (default from the contracts registry). The
  wallet reads the dApp allowlist, the RP ID and the brand name of the tenant that owns its host
  from wallet-api's `/api/v1/tenant-config`: set them on the tenant in the console. No variable
  sets them. On a host that is no tenant, or if that request fails, the wallet accepts no dApp.
  No node or bundler URL: the wallet uses wallet-api's
  `/api/v1/rpc/<chainId>` and `/api/v1/bundler/<chainId>` relays (`GIANO_RPC_URL` /
  `GIANO_BUNDLER_URL` exist only to dial them directly in development).
- **bundler** (optional in-stack, `giano-bundler`) — `GIANO_CHAINS`, the same backend chain
  document wallet-api reads (`packages/contracts/chains.ts`; each RPC needs `eth_call` state
  overrides, not `debug_traceCall`), and `BUNDLER_EXECUTOR_PRIVATE_KEYS` (from a secret, funded on
  every chain served). One process serves every chain at `POST /<chainId>`; a multi-chain wallet-api
  points `BUNDLER_BASE_URL` at it. The old `BUNDLER_RPC_URL` and `ALTO_*` variables are refused.
  `bundler.lookupRpcUrl` moves `eth_getUserOperationReceipt` and `eth_getUserOperationByHash` to
  another RPC. These two answer anyone, so give them an RPC users may read through when submission
  uses one they may not. On Silent Data that is the public RPC, and there the by-hash lookup
  answers null. The bundler checks at start-up that the lookup RPC serves the same chain, and waits
  until it does (see `packages/contracts/chains.ts`).

`ENTRYPOINT_ADDRESS`/`FACTORY_ADDRESS` default from
`@appliedblockchain/giano-contracts` for known chains; set them explicitly for others.

## 4. Database

External Postgres by default. Run the init step, `node dist/init.js` (`DATABASE_URL`,
`GIANO_ENVIRONMENT`), to completion before wallet-api, which then runs with
`RUN_MIGRATIONS=false`; `deploy/docker-compose.reference.yml` does this with an `init` service. It
applies migrations and writes the environment's bootstrap platform admins into an empty
`platform_admins` table. `RUN_MIGRATIONS=true` on the wallet-api, or the one-shot `node dist/migrate.js` (the Helm
chart runs it as a pre-install/upgrade hook Job), still apply migrations alone. Migrations are
backward-compatible across one minor.

## 5. Contracts

Use the published `giano-contracts` deployments for supported chains. The `giano-contracts-deployer`
one-shot (the Helm pre-install hook) runs with `RPC_URL`, `CHAIN_ID`, `NETWORK` (the chain's class,
`mainnet` or `testnet`; `deployer.network` in the chart) and `ROLE_ADMIN` (the paymaster's role admin)
and **no key**. For a chain adopted with an address override or by another key, also pass the chain's
profile and committed deployment record (`CHAIN_PROFILE_JSON` and `DEPLOYMENT_RECORD_JSON`;
`deployer.chainProfile` and `deployer.deploymentRecord`, set with `--set-file`): without them the Job
looks for the contracts at the class's deterministic addresses only. It checks that every contract is
at the chain's registered addresses with a release's code (verified by release fingerprint), that an
existing paymaster is configured as the run expects, and emits `giano-addresses.<chainId>.json`. Addresses are per
chain (`getGianoDeployment(chainId)`): every chain of a class normally shares the deterministic
addresses of that class's canonical deployer, so testnet and mainnet addresses differ. Only the
class's canonical deployer can deploy to those addresses; both deployer keys are development-team
keys kept in 1Password (`docs/key-ceremony.md`) and are never given to a client deployment.
**Never put `DEPLOYER_PRIVATE_KEY` in a client's secret.**
Adopting a new chain is a request to Applied Blockchain; the Job fails on a chain where a contract is
missing.

**Your own contracts on a chain you serve alone (BR-25).** A self-hosted install that serves one
chain can deploy its own contracts with its own key: `SELF_HOSTED=true` and `DEPLOYER_PRIVATE_KEY`
on the deployer (`core --self-hosted`). That key becomes the chain's deployer, so its
own CREATE3 addresses are the expected ones, on a testnet or a mainnet, with no wizard. It must not
be a Giano canonical deployer. The result is a wallet universe of its own: your users' wallet
addresses exist only on your deployment. The run marks the chain's deployment record as
self-hosted, with your key as its deployer. Every later command reads the record and takes that key
as the chain's deployer, with no flag: provisioning, sponsorship, `core` reruns, `upgrade` (signed
with the same key) and the doctor. Then `timelock` and `handoff` (`deploy:cli`, with the same
`--record-dir`) hand the paymaster's timelocked roles to your timelock. They take the contracts from
the record, so they need no flag either. A record that an earlier release wrote has no marker: run
the deployer once more with `SELF_HOSTED=true` and the same key. It deploys nothing and adds the
marker.

## 6. Tenants

Tenants are created, edited, suspended and deleted at runtime by Giano's platform admins (on a
`reference` install, your own, from `GIANO_BOOTSTRAP_ADMINS`), in paymaster-admin's Platform area (`/v1/platform/*`, signed in with EIP-4361) — no restart.
The platform admins are rows too: the init step bootstraps an environment's first platform admins
into an empty table, and from then on they add and remove each other in the console's Admins tab.
wallet-api boots with no tenants. Each tenant carries its `walletOrigin` (host = RP ID),
origins, `openRegistration`, admin keys and `corsOrigins` (your dApp origins, for the public
receipt endpoint). Every write is validated (every `expectedOrigins` host must be
at-or-under the tenant's RP ID, and no origin may belong to two tenants). The RP ID is
immutable per tenant; origins, registration mode, admin keys and policy can be edited.
Admin keys are generated by the server and shown once. `TENANTS_SEED` is retired and no
longer read. Registration model per tenant: `openRegistration: true` for
demos, or `false` + the tenant's backend calling `POST /v1/webauthn/options`
server-to-server with one of its admin keys as bearer.

Registration creates a user; it never adds a passkey to a user who already holds an active one.
A user adds a device through a pending addition, which they start from a session
([Wallet management](#wallet-management-opening-it-from-your-app)).

What `POST /v1/webauthn/options` says about an `externalUserId` depends on who asks:

- **With the tenant's admin key** (your backend, on either registration mode): `userExists`,
  `credentialIds` (the user's active passkeys) and `kind: "auto"` resolved by them
  (`authentication` when the user has a passkey, else `registration`). `kind: "registration"` for a
  user who may not register returns `409 already-registered`.
- **Without it** (possible only with `openRegistration: true`): the caller is known by nothing
  but an `Origin` header, which any non-browser client can set, so the answer is the same for a
  known and an unknown id. `userExists` is `false`, `credentialIds` is empty, `kind: "auto"` and
  `kind: "registration"` both give a registration challenge and never a `409`, and
  `kind: "authentication"` gives a challenge bound to no user, as `discoverable: true` does. The
  wallet decides whether to sign in or create from what the device remembers and from the user's
  choice, and signs in with a discoverable passkey. A registration for an id that already has a
  user is refused by `POST /v1/webauthn/registration/verify` (`409 already-registered`), after the
  passkey was created; the Giano wallet then asks the browser to drop that passkey (WebAuthn Signal
  API, where offered). That refusal still says the id is taken to anyone who completes a
  registration for it, as any sign-up does. Use external user ids that cannot be guessed on an
  open-registration tenant (the Giano wallet uses random ones), and close registration in
  production.

A user whose passkeys were all removed is handled by registration mode:

- `openRegistration: true`: registration is refused (`409 already-registered`), because the request
  proves nothing about who the caller is. Giano cannot give that user a new
  passkey; their wallet stays under its remaining on-chain owners.
- `openRegistration: false`: your backend vouches for the request with its admin key, so it may
  register a new passkey for that user. The new passkey derives a new wallet address; it is not an
  owner of the user's existing wallet.

## 7. Gas sponsorship

Optional, and off unless `SPONSORSHIP_ENABLED=true`. When it is on, a tenant funds **its own** gas
balance and pays Giano a fixed fee per sponsored transaction. This section is the tenant-facing
contract; the operator runbook is in
[`DEVELOPER-GUIDE.md` §5.6](./DEVELOPER-GUIDE.md#56-gas-sponsorship-paymaster).

### 7.1 What a tenant has to do

1. **Be registered on the paymaster.** Giano does this at onboarding, against the tenant's own
   withdrawal address. Only that address can ever withdraw the balance.
2. **Fund the balance.** `GET /v1/admin/sponsorship/balance` with the tenant's admin key returns the
   paymaster address and the exact call (`depositFor(<tenantId>)`). A bare transfer to the paymaster
   is rejected — funds must be attributable to one tenant, and a plain transfer carries no tenant.
3. **Switch sponsorship on.** `PUT /v1/admin/sponsorship` holds the settings. Until they are
   written the tenant sponsors nothing; that is the intended default, not a fault.
4. **Say which contracts to sponsor.** `POST /v1/admin/sponsorship/rules`, once per contract.
   Until a rule is active the tenant sponsors nothing, wallet management included.

```json
{
  "enabled": true,
  "maxCostPerTxWei": "500000000000000000",
  "lowBalanceThresholdWei": "1000000000000000000"
}
```

```json
{ "contract": "0xYourToken", "functions": ["transfer(address,uint256)"] }
```

`GET /v1/admin/sponsorship` returns a `version`, also as an `ETag`. Send it back as
`If-Match: "3"` on a `PUT` or `PATCH`: a write from a stale version is refused with `412`, with the
current version, so a concurrent edit is never lost. A write without `If-Match` is still accepted,
and is deprecated.

There is deliberately no way to express "any contract". `functions: "all"` covers allowing a
contract without enumerating its ABI. Function signatures are normalised to selectors on write, so
either form works. An invalid rule or setting is rejected with per-path messages and **not stored**
— it is never interpreted permissively.

**Rules, one at a time.** Each rule is a record with an `id`, and a contract has at most one active
rule:

| Endpoint | Does |
| --- | --- |
| `POST /v1/admin/sponsorship/rules` | Creates a rule: `201`. `409 duplicate-contract` when the contract already has an active rule, `409 rule-limit-reached` at the limit (`SPONSORSHIP_MAX_RULES_PER_CHAIN` active rules per chain, 1000 by default) |
| `GET /v1/admin/sponsorship/rules` | Active rules, newest first, a page at a time (`cursor`, `limit`); filters `contract`, `clientReference`, `includeExpired=true` |
| `GET` / `PATCH` / `DELETE /v1/admin/sponsorship/rules/:id` | Reads one rule; changes its `functions` or `expiresAt` (`null` removes the expiry); removes it |
| `GET /v1/admin/sponsorship/rules/events` | Who created, changed or removed which rule, and when |

A rule may carry a `clientReference` (1 to 128 characters from `A-Z a-z 0-9 . _ : -`), such as
the id of the payment it is for. A create that repeats a reference returns the existing rule with
`200` when it describes the same rule, and `409 client-reference-conflict` when it does not, so a
retried request never adds a second rule. A rule may also carry an `expiresAt`: after that time it
allows nothing, does not count toward the limit, and is removed.

**Contracts you deploy at run time.** When your app deploys a contract per payment or per group,
at an address you can predict (`CREATE2`, or a factory's `cloneDeterministic`), create the rule
for the predicted address **before** the deployment, with a `clientReference` and an `expiresAt`.
The user's first call to the new contract is then sponsored with no delay. Allow the factory too,
with its own rule, so the deployment itself is sponsored:

```json
{
  "contract": "0xPredictedEscrow",
  "functions": ["confirm()", "release()"],
  "clientReference": "milestone-42",
  "expiresAt": "2027-01-31T00:00:00Z"
}
```

If the factory lets anyone deploy, bind the salt to the caller (the factory hashes `msg.sender`
into it), or check what was deployed before relying on the rule: otherwise someone else can deploy
first at the predicted address, with their own initial state, and your rule sponsors calls to
it.

**Deprecated: `allowlist` in the settings.** For one minor release, `PUT` and `PATCH
/v1/admin/sponsorship` still accept an `allowlist` array, and `GET` still returns one. It covers
the rules with neither a `clientReference` nor an `expiresAt`: a write replaces exactly those
rules, and refuses a contract that already has another kind of rule. Move to the rules endpoints.

**Wallet management is sponsored, and you do not configure it.** Transactions the wallet makes to
itself to add or remove an owner (a passkey or an address), for example during recovery, are covered
under platform policy and a platform cost cap, with no entry in your allowlist. A plain value
transfer from the wallet to itself (no calldata) is covered the same way.

Wallet management is detected by a fixed list of wallet functions: `addOwnerAddress`,
`addOwnerPublicKey` and `removeOwnerAtIndex`, each called with no value. Every other call from the
wallet to itself is refused with `contract-not-allowed`, even though the target is the user's own
wallet. This includes `execute`, `executeBatch`, `upgradeToAndCall`, `signedStaticCall` and
`removeLastOwner`. Several of these run calls or code they carry as a payload, which your allowlist
would never see, and `removeLastOwner` locks the wallet for good. Wallet upgrades are therefore not
sponsored. A self-administration function added to the wallet later is not sponsored until the
platform adds it to the list; until then, the user pays the gas.

This is deliberate, and it protects your users from your own configuration: adding a passkey on a
new device is exactly when a user holds no native token and has no way to obtain one, so a recovery
path that depended on you having listed something would break for the users who need it most.

You can adjust it in two ways, and neither is required:

```json
"walletManagement": { "enabled": true, "maxCostPerTxWei": "100000000000000000" }
```

`maxCostPerTxWei` here may only **lower** the platform cap — a higher value is rejected on write, not
silently clamped. `"enabled": false` switches sponsorship of wallet management off for your tenant
entirely; think carefully before using it, because your users then cannot add a passkey to a new
device without holding native token themselves.

### 7.2 The interface a bring-your-own wallet uses

`POST /v1/paymaster` speaks [ERC-7677](https://eips.ethereum.org/EIPS/eip-7677) — JSON-RPC 2.0 with
`pm_getPaymasterStubData` and `pm_getPaymasterData` — so standard wallet tooling works unmodified.
It is reached through the tenant's own edge, same-origin under `/api`, and needs no onboarding
change:

```ts
const paymaster = createErc7677PaymasterClient({
  url: '/api/v1/paymaster',
  chainId,
  getSessionToken: injection.getSessionToken,
  // wallet-api's 401 means the session ended: drop it in one place, the injection
  onUnauthorized: injection.onUnauthorized,
});
// the relay (/api/v1/bundler/:chainId) is behind the session too; sessionFetch carries it there
const transport = http(bundlerUrl, { fetchFn: injection.sessionFetch });
const bundler = createBundlerClient({ chain, transport, paymaster });
```

Requests carry the wallet session bearer, as an `Authorization` header only. wallet-api's CORS
allows no credentials, so never send these requests with `credentials: 'include'`. A `401` means
the session ended (idle, expired, capped out or revoked) and will not come back: the client throws
`SessionEndedError` (code 4100), and your wallet should ask the user to sign in again rather than
retry. Send the token to wallet-api and nowhere else: if your sponsorship service or bundler is
not wallet-api's, pass `sessionEndpoint: false` to the paymaster client (`injection.isWalletApiUrl`
tells you which), and give the bundler transport `injection.sessionFetch`, which attaches the
token to wallet-api URLs only.

Where your wallet keeps the token is your choice, and its exposure is the same as the stock
wallet's: anything that can run script on your wallet origin can read it, so a strict Content
Security Policy is the defence. A stolen token cannot move funds (every operation still needs a
passkey signature), but until it expires it can read the user's credentials and spend the
tenant's relay and sponsorship budgets. The trade-offs, and why the stock wallet keeps it in
`localStorage` rather than a cookie, are in [`ARCHITECTURE.md`](./ARCHITECTURE.md), "Wallet
sessions, and what a stolen one is worth". The tenant is taken from the session, never from the
request — so a session cannot be used to spend another tenant's balance — and the sender must be
that session's own wallet.

**Refusals are expected outcomes, not errors.** Each carries a stable `error.data.reason` your UI
should key off (never the message, which may be reworded):

| `reason` | Means | Retry? |
| --- | --- | --- |
| `sponsorship-disabled` | Off for this tenant | no |
| `no-sponsorship-config` | No rules configured, or they no longer validate | no |
| `contract-not-allowed` | The target is not allow-listed, or it is a call from the wallet to itself that is not wallet management (§7.1) | no |
| `function-not-allowed` | The contract is allowed, this function is not | no |
| `wallet-management-not-sponsored` | A wallet-management call, and you have set `walletManagement.enabled: false` | no |
| `cost-exceeds-cap` | Above the per-transaction cap, or priced far above the chain's current fees (a wallet should take its fees from the chain, as viem's `estimateFeesPerGas` does) | when fees fall |
| `insufficient-balance` | The tenant has no available balance | after funding |
| `tenant-in-deficit` | An overdraw must be settled first | after funding |
| `not-your-wallet` | The sender is not this session's wallet | no |
| `chain-or-entrypoint-mismatch` | Wrong chain or EntryPoint | no |
| `temporarily-unavailable` | The service could not be reached | **yes** |
| `sender-limit` | This wallet has too many sponsored operations in flight | after its pending operations land |

`temporarily-unavailable` is separate from every rule refusal on purpose: the sponsorship service is
on the critical path for transacting, and an outage must not be mistaken for a misconfiguration.

**Your Wallet Origin app must check before it offers approval.** Call `checkSponsorship` (the same request,
with a refusal returned as a value) when the review screen mounts, and render no approve button
until it answers. A user must never be asked for a fingerprint or a face scan for a transaction that
cannot be paid for. `e2e/wallet-byo/` is the working reference.

### 7.3 What a transaction costs, and how to reconcile it

Each sponsored transaction debits the tenant for three things, kept separate so they can be audited:

| Component | What it is | Where it goes |
| --- | --- | --- |
| Gas | What the network charged | Reimburses the paymaster's deposit |
| Fee | Giano's fixed platform fee, pinned at authorisation | Giano's treasury |
| Overhead | Network costs the contract cannot observe at settlement — the accounting step's own gas, and the network's penalty on over-estimated gas limits | Nobody: it leaves the ledger, mirroring money that left the deposit |

The fee in force is **pinned into each authorisation**, so a rate change cannot alter what an
already-authorised transaction charges. The fee is charged whether the transaction succeeds or
reverts — a reverted transaction still consumed real gas and still consumed the service.

The overhead is a deliberate slight over-charge, because under-charging would let the ledger promise
more than the deposit holds. Giano monitors the residue and treats unexpected growth as a
mis-calibration to be corrected, not as revenue.

Three read endpoints, all tenant-scoped by the admin key, all derived from on-chain events and all
carrying the block height they were computed at, so the figures can be reproduced independently:

| Endpoint | Returns |
| --- | --- |
| `GET /v1/admin/sponsorship/balance` | Balance, outstanding reservations, available, deficit, the fee in force, and where to fund |
| `GET /v1/admin/sponsorship/spend` | Every settled transaction with gas, fee and overhead separately, each traceable to a `Sponsored` event |
| `GET /v1/admin/sponsorship/decisions` | Every decision, refusals included, with the rule-by-rule results and the ids of the rules that allowed it (`ruleIds`) — this is what answers "why did my user see a refusal?" |

### 7.4 Custody: the honest limits

- The balance is **the tenant's money**, held in a contract, not a credit balance with Giano.
- **Only the tenant's registered withdrawal address can withdraw it.** No Giano role can move it —
  not individually and not in combination — and withdrawal keeps working even while the paymaster is
  paused, because a pause must halt sponsorship without trapping funds.
- **The upgrade authority is the exception.** An upgrade can replace the logic that enforces all of
  the above. That is a trust position rather than a technical safeguard. It is constrained by process:
  the upgrade role is held by a timelock whose proposers are a multi-party account, so every upgrade
  is queued publicly and executable only after a published delay — long enough to withdraw first if
  you object. There is no bypass, including for changes presented as urgent.
- **Losing the withdrawal key strands the balance permanently**, because by design nobody else can
  move it. Rotation exists and should be used before a key is lost, not after.

So "Giano cannot take your funds" is true of Giano's day-to-day operation and conditional on the
upgrade controls. We would rather say that than let the shorter version stand.

## 8. Health checks

- wallet-api: `GET /healthz` (liveness), `GET /readyz` (DB ping, and the sponsorship signer when
  sponsorship is enabled — a deployment that cannot sponsor does not report itself ready),
  `GET /v1/version`;
  `GET /metrics` (Prometheus, `tenant`-labelled; bearer-gated when `METRICS_BEARER_TOKEN`
  is set).
- wallet-web: `GET /` (nginx).
- bundler: `GET /health` — each chain's status; 200 while any chain is ready.

## 9. SDK snippet (dApp)

```ts
import { createGianoWalletProvider, createGianoConnector, giano } from '@appliedblockchain/giano-connector';
import { http } from 'viem';
import { baseSepolia } from 'viem/chains';

// One provider per chain, bound for its life; the read path is answered dApp-side.
const provider = createGianoWalletProvider({ walletUrl: 'https://wallet.yourapp.com', chain: baseSepolia, transport: http() });
const connector = createGianoConnector({ provider }); // wagmi
const wallet = giano({ provider });                   // RainbowKit, inside connectorsForWallets(...)
```

The published packages' type declarations need **TypeScript 5.0.4 or later** in the consuming
project (viem's floor); they are checked against 5.0.4, 5.5, 6.0 and 7.0.

See `packages/connector/README.md` for the full API and the 0.x → 1.x migration guide. The reference
integration is `services/custom-example`: every method above is reachable from its UI, every
failure path is a control, and every outcome is recorded with its receipt — its `Adapters` card is
exactly the wagmi + RainbowKit wiring shown here.

### Chains: how a dApp names one, and what a refusal means

The `chain` you pass to `createGianoWalletProvider` is not only the read path — it is **declared
to the wallet origin** when the popup session is established, and the wallet either grants it or
refuses the connection outright (MC-01–MC-06). There is no default chain: a connection that names
none is refused, and the SDK always names the chain you constructed it with, so this costs you
nothing (MC-11, MC-12).

- **The chain is fixed for the life of the provider.** To address another chain, construct
  another provider — two instances against the same wallet origin coexist cleanly, with separate
  sessions and caches (MC-10). `wallet_switchEthereumChain` / `wallet_addEthereumChain` are
  refused with EIP-1193 `4200`, and the wagmi adapter's `switchChain` throws a typed
  `UnsupportedChainSwitchError` (MC-14, MC-15).
- **A refusal is diagnosable without the wallet's configuration.** When the wallet origin does
  not serve your chain, `connect`/`eth_requestAccounts` rejects with `UnsupportedChainError`
  (code `4902`, EIP-3326) carrying `requestedChainId` and `supportedChainIds` (MC-04). That is
  permanent — resolve it with the wallet operator. A `4901` means the chain is served but
  temporarily unreachable, and is worth retrying (MC-55).
- **One address, every chain.** The same passkey controls the **same smart-account address on
  every chain the deployment serves** — guaranteed by construction (canonical factory and
  implementation at identical addresses, verified at the wallet-api's boot) and never by a
  mapping table (MC-16, MC-17). Funds sent to the user's address on any served chain reach the
  same wallet. The account deploys lazily per chain: "not yet deployed on this chain" is
  normal, and the first transaction there deploys it (MC-29, MC-30).
- **Sponsorship is per chain.** A tenant configures and funds gas sponsorship independently on
  each chain; nothing is inherited, and an authorisation issued for one chain is unusable on
  another (MC-65, MC-67, MC-69). See `specs/CHAIN-ADOPTION.md` for what serving a new chain
  involves.

### The name of a new passkey (`passkeyUserName`)

The user's password manager lists a new passkey under your brand (your tenant's `branding.name`).
Give the provider a name the user recognises, such as their email, and the passkey a connect creates
is named `<brand> · <name>`, for example "Portafino · maria@example.com":

```ts
let currentUser: { email: string } | undefined; // your application's own session

const provider = createGianoWalletProvider({
  walletUrl: 'https://wallet.yourapp.com',
  chain: baseSepolia,
  passkeyUserName: () => currentUser?.email, // read at each connect; a plain string works too
});
```

- **Format.** The brand always comes first and your application cannot change it. The connect screen
  shows the user the full name before they create the passkey.
- **Rule.** 1 to 120 characters after trimming, without control, formatting or line separator
  characters: the rule of an invite's label. An invalid name never fails a connect. The SDK leaves it
  out and warns in the console without printing it, and the wallet checks it again.
- **Fallback.** Without a valid name, the passkey is named after the brand alone. A passkey the user
  adds later, from Manage or from another device, is too, because Giano does not store the name. A
  passkey created from a member invite is named after the brand and the invite's label.
- **Privacy.** An email you give here becomes visible in the user's password manager, which may sync
  it or share it. Giano does not send it to wallet-api, store it or log it.
- **Uniqueness.** Names are not unique. If a user creates two wallets with the same name, their
  passkeys look the same, and the user may have to connect again with the other one.

A wallet UI of your own must enable this: see the `appPasskeyNames` option in
`packages/wallet-kit/README.md`.

### Reaching the right account (`loginHint` and `prompt`)

The wallet keeps its own session on the wallet origin, so the person using your application may not
be the one signed in to the wallet: a shared computer, or someone with two accounts. Tell the wallet
what you know, as an OpenID Connect client does with `login_hint` and `prompt`:

```ts
let user: { walletAddress?: string } | undefined; // your application's own session

const provider = createGianoWalletProvider({
  walletUrl: 'https://wallet.yourapp.com',
  chain: baseSepolia,
  loginHint: () => user?.walletAddress, // the account you have on record for this user
  prompt: () => (user && !user.walletAddress ? 'create' : undefined), // a new user has none yet
});

const [address] = await provider.request({ method: 'eth_requestAccounts' });
if (user?.walletAddress && address.toLowerCase() !== user.walletAddress.toLowerCase()) {
  // The user connected another account. Refuse it here: the wallet does not.
}
```

| You send | What the connect screen does |
| --- | --- |
| nothing | Names the account signed in, and leads with "Continue with this account". With no session, leads with "Sign in with my passkey" |
| `loginHint`, and that account is signed in | The same |
| `loginHint`, and another account is signed in | Says "You're signed in with a different account", and leads with "Use another passkey" |
| `prompt: 'create'` | Leads with "Create a new account", and names the account signed in, if there is one |
| `prompt: 'select_account'` | With a session, shows "Choose an account" and gives every action the same weight |

- **They guide the user and decide nothing.** Every action stays on the screen, whatever you send. A
  new user can still press "Continue with this account" and give you someone else's address, and Giano
  cannot tell. **Check the returned address against your own record, and at sign-up refuse an address
  that already belongs to another of your users.** The hints are not a security check.
- **The wrong account.** With a `loginHint`, the wallet compares the account after the passkey prompt.
  If it is another one, the user reads "This isn't the account the app expected" before you hear back,
  and can try again, continue with that account, or cancel. A cancel answers `4001`.
- **Functions.** Use a function when the value depends on your user. It is read at each connect and must
  be synchronous. A plain `prompt: 'create'` would apply to every later reconnect too.
- **One connect.** To set them for a single connect, pass them with the request, where they win over the
  options: `params: [{ loginHint, prompt }]`.
- **Invalid values.** `loginHint` must be an address, in any letter case, and `prompt` one of the two
  values above. Anything else is ignored and never fails a connect; the SDK warns in the console
  without printing the value.
- **Together.** With `prompt: 'create'`, `loginHint` is ignored: a new account is never the one you
  expect.

A wallet UI of your own must enable this: see the `accountSelection` option in
`packages/wallet-kit/README.md`. A wallet that did not enable it ignores both values.

### Signing the user out (`signOut`)

Your application and Giano each have a session, as with "Sign in with Google". Giano's stays open until
it expires (by default after an hour without use, or a day at most), whatever yours does:

| You call | Your application | Giano session on this browser | The user's other devices |
| --- | --- | --- | --- |
| `provider.disconnect()` | disconnected | open | signed in |
| `wallet_revokePermissions`, or wagmi's `disconnect` | disconnected, and the wallet is asked to forget the connection | open | signed in |
| `provider.signOut()` | disconnected | **ended** | signed in |
| `POST /v1/admin/sessions/revoke` from your backend, with the tenant admin key and `{ walletAddress }` | unchanged | **ended** | **signed out** |

`disconnect()` and `signOut()` are local to your application and open no popup. The wallet keeps your
origin in the connections the user approved, which changes nothing the user sees: the next connect asks
for their approval again.

`wallet_revokePermissions`, which is what wagmi's `disconnect` sends, also asks the wallet to forget
that connection. For this it opens the wallet popup for a moment, so call it from a user gesture:

- **Best effort.** Your application is disconnected and the request resolves with `null` whatever
  happens: when the browser blocks the popup, when the wallet does not answer within 10 seconds, or when
  it answers with an error. The SDK then warns in the console, and the wallet keeps the connection until
  the user connects and disconnects again. Until the request resolves, at most those 10 seconds, your
  application still shows the account.
- **Nothing to forget.** A provider with no connected account opens no popup.
- **One `disconnect` event,** when the request resolves.
- **One connection per origin.** The wallet keeps one connection for your origin, not one per chain.
  With a provider for each chain, a revoke through one ends it for all of them: the others drop their
  account at their next wallet request, which fails with `4100`. Use `disconnect()` to leave one chain
  only.
- **The Giano session stays open.** The user is still signed in to the wallet.

On a browser that other people may use, call `signOut()` from your own sign-out and from your inactivity
timeout:

```ts
async function signOutUser() {
  const { ended } = await provider.signOut();
  if (!ended) console.warn('The Giano session may still be open on this browser');
  await endMyOwnSession();
}
```

- **No popup.** It works without a user gesture, and the request survives a redirect started right after
  the call.
- **What `ended` means.** `true`: the Giano session your application connected with is over, also if it
  had already ended. `false`: that is not confirmed, because the wallet service did not answer, the
  wallet does not support this yet, or the user closed a wallet window in which they may have signed in
  again. Your application is disconnected either way. After a failed request, call `signOut()` again to
  retry.
- **A connect in progress.** One that is still finishing when you call `signOut()` or `disconnect()`
  rejects, so your application stays disconnected.
- **wagmi and RainbowKit.** Also call wagmi's `disconnect` after `signOut()`. wagmi does not hear of the
  provider's sign-out, so `useAccount()` would still show the account. In this order no popup opens:
  after `signOut()` the provider has no connected account, so wagmi's `disconnect` asks the wallet
  nothing.
- **Shared by applications.** Applications of one tenant share the wallet and its session, so the user is
  signed out of Giano for all of them. The others find out at their next wallet request, which fails with
  `4900` or asks the user to sign in.
- **Another session.** If the user has since signed in to Giano again without your application open, that
  newer session is not ended.
- **CORS.** Your origin must be in the tenant's `corsOrigins`, as for transaction receipts. Without it the
  session ends, but the browser hides the answer and `ended` is `false`.

How it works: on connect, the wallet gives the connector a *sign-out handle*, a value that can end that one
session and do nothing else. `signOut()` sends it to `POST /v1/sessions/revoke`, which follows OAuth 2.0
Token Revocation (RFC 7009). In OpenID Connect terms it plays the part of `id_token_hint` in RP-Initiated
Logout. Unlike that standard, there is no redirect to the wallet and no question to the user, who has just
chosen to sign out.

To try it, open the **Sign-in** tab of the reference dApp (`services/custom-example`).

### Batches: several calls, one approval (`wallet_sendCalls`)

When several calls belong together, such as an ERC-20 `approve` followed by the call that spends
the allowance, send them as one batch with EIP-5792 `wallet_sendCalls`. The user sees every call on
one review screen and approves once, with one passkey prompt. The wallet submits the calls as one
user operation, so they all take effect or none does.

viem and wagmi speak EIP-5792 already, so their actions work unchanged:

```ts
import { createWalletClient, custom } from 'viem';
import { sendCalls, waitForCallsStatus } from 'viem/actions';

const client = createWalletClient({ account, chain: baseSepolia, transport: custom(provider) });

const { id } = await sendCalls(client, {
  calls: [
    { to: token, abi: erc20Abi, functionName: 'approve', args: [escrow, amount] },
    { to: escrow, abi: escrowAbi, functionName: 'fund', args: [milestoneId, amount] },
  ],
});
const { status, receipts } = await waitForCallsStatus(client, { id }); // 'success' | 'failure'
```

Or directly on the provider:

```ts
const { id } = await provider.request({
  method: 'wallet_sendCalls',
  params: [{ version: '2.0.0', chainId: '0x14a34', atomicRequired: true, calls: [{ to, data }, { to, data }] }],
});
const status = await provider.request({ method: 'wallet_getCallsStatus', params: [id] });
```

**What the provider answers.**

| Method | Answer |
|---|---|
| `wallet_sendCalls` | Opens the wallet popup. Resolves with `{ id }` once the user approved and the operation was accepted for relay. `id` is the user operation's hash. `4001` when the user rejects. |
| `wallet_getCallsStatus` | Answered without a popup, from wallet-api's public receipt route. One read per call: poll it yourself, or use viem's `waitForCallsStatus`. |
| `wallet_getCapabilities` | Answered without a popup or a session: `{ "<your chain, hex>": { "atomic": { "status": "supported" } } }`. A question about another chain alone gets `{}`. The wagmi connector reports the same when wagmi connects with capabilities. |
| `wallet_showCallsStatus` | Refused with `4200`: the wallet has no status screen. |

**The status.** `wallet_getCallsStatus` answers `version: "2.0.0"`, the `id`, the batch's chain id
and `atomic: true`, with one of three statuses. The chain id is the chain the batch was sent on, which
wallet-api records. It is not necessarily the chain of the provider you ask: a batch sent through
another chain's provider is reported on its own chain.

| `status` | Meaning | `receipts` |
|---|---|---|
| `100` | No receipt yet. | `[]` |
| `200` | The operation succeeded: every call took effect. | One receipt, `status: "0x1"`. |
| `500` | The operation reverted: no call took effect. | One receipt, `status: "0x0"`. |

The receipt carries the bundle transaction's `transactionHash`, `blockHash`, `blockNumber` and
`gasUsed`, and the logs of your operation only. Its `status` is the operation's own outcome. Do not
read the bundle transaction's status instead: an operation that reverts sits inside a bundle
transaction that succeeded.

An id that is not a 32-byte hash is refused with `5730`. A hash this deployment never relayed
reads as `100` for as long as you ask, because wallet-api cannot tell it from an operation that is
not included yet. Use the id `wallet_sendCalls` returned, and give your wait a timeout (viem's
`waitForCallsStatus` has one).

**What the wallet refuses, before the user sees anything.**

| Refused when | Code |
|---|---|
| the request is malformed, or its `version` is not `2.0.0` | `-32602` |
| `chainId` is not the provider's chain | `5710` |
| `from` is not the connected account | `4100` |
| the batch has no call | `-32602` |
| the batch has more than **10** calls | `5740` |
| a call has no `to` (a contract creation) | `-32602` |
| the request carries an `id` of your own | `-32602` |
| a capability is not marked `optional: true` | `5700` |
| a call targets the user's own account with calldata | `4100` |

- **`paymasterService` (ERC-7677) is not supported.** Sponsorship is the tenant's decision, through
  its rules (§7), and an application cannot name a paymaster. Sent as required, the capability is
  refused with `5700`. Sent with `optional: true`, it is ignored. Drop it, or mark it optional.
- **`atomicRequired` may be true or false.** Every batch is atomic.
- **The batch id is the wallet's.** You cannot choose it.

**Sponsorship covers a batch whole or not at all.** wallet-api decodes every call of the batch and
checks each against your rules (§7.1). When one call is not allowed, the whole batch is refused:
the review screen shows the refusal and offers no approve control. A batch is never partly
sponsored. Add a rule for every contract and function your batches call.

**Review `maxCostPerTxWei` when you adopt batches.** The cap applies to the whole user operation,
and a batch costs more gas than any one of its calls. A batch above the cap is refused with
`cost-exceeds-cap`, on the review screen, before any passkey prompt.

**Publish a description for every contract a batch calls** (see "Transaction descriptions on the
review screen" below). Each call is described on its own. One call the wallet cannot describe puts
the "cannot be explained" warning above the whole batch, naming the call, and shows its raw data.

**A reverted batch still costs gas**, which the tenant pays when it is sponsored, as for a single
call.

**A wallet origin on an older release** answers `wallet_sendCalls` with "method not supported".
viem's `sendCalls` then fails, or, with `experimental_fallback`, sends one `eth_sendTransaction`
per call: several approvals, not atomic. Upgrade the wallet origin with the connector.

`eth_sendTransaction` is unchanged. It still returns a user operation hash, to be awaited with
`waitForUserOperationReceipt`. For a batch, use `wallet_getCallsStatus`.

### Wallet management (opening it from your app)

Your application's entire involvement in wallet management is **opening the interface** — it
implements no credential handling, no ceremony, and no owner-set construction of its own
(WM-54, WM-65). The SDK exposes one function for it:

```ts
// From a user gesture (it opens the wallet popup). Takes NO arguments and resolves with
// NOTHING: the app cannot pre-fill the form, preselect a credential, or learn the owner set —
// its whole power is showing the user their own wallet's management screen (WM-39, WM-40).
const returned = await provider.openWalletManagement();
// The reference dApp treats anything other than `undefined` here as a violation and records it.
```

It follows the `giano_`-namespaced transport convention, so no standard EIP-1193 method changes
shape (WM-55). A blocked popup surfaces the same way every other popup-blocked path does (WM-59).
From there the user sees every credential that can act on their wallet — read from the chain, not
from a registry cache — can name them, add a passkey on the current device or a second one, add an
externally-owned account, and remove one they no longer trust. Every change is a consented,
sponsored, audited on-chain operation authorised only by a credential the wallet already
recognises; the backend never gains an authority over any wallet (BR-02, BR-03).

**The API a bring-your-own wallet drives.** A tenant serving its own wallet interface reaches the
same capabilities against the same endpoints — there is no Giano-specific privilege (WM-60). The
surface, all under an authenticated session except the two claim endpoints (which a second device
with no session uses, and which authorise nothing):

| Endpoint | Purpose |
|---|---|
| `GET /v1/me/credentials` | The registry rows — names, public keys, transports, `removedAt` — to join against the on-chain owner set by owner bytes (WM-02, WM-04) |
| `PATCH /v1/me/credentials/:id` | Set or change a credential's name (WM-07) |
| `POST /v1/me/credentials/:id/removed` | Mark a credential no longer an owner *after* the chain confirms it — verified server-side; revokes its sessions (WM-31) |
| `POST /v1/wallet/pending-additions` | Open a cross-device handoff slot; returns a single-use, short-lived claim code (WM-19) |
| `GET /v1/wallet/pending-additions/:id` | Poll the slot for the deposited public key (to display and compare its fingerprint, WM-20) |
| `POST /v1/wallet/pending-additions/:id/complete` | Bind the deposited credential to the wallet, *after* the owner change confirmed on-chain (WM-15) |
| `POST /v1/wallet/pending-additions/:id/decline` | Abandon the slot; a declined fingerprint is counted and alertable (WM-52) |
| `POST /v1/wallet/pending-additions/unsaved` | Of the public keys named, the ones deposited and never bound to the wallet, so a passkey added on-chain whose save failed can be saved later from the owner list |
| `POST /v1/wallet/pending-additions/claim` (no session) | Resolve a claim code to a registration challenge for the new device |
| `POST /v1/wallet/pending-additions/claim/fill` (no session) | Deposit the new device's credential into the slot — inert until signed for |
| `POST /v1/wallet/owner-events` | Audit an owner change the registry has no row for (an externally-owned account) |

The full request/response shapes are in the OpenAPI document (`/docs`), and
`packages/wallet-core`'s `management` module (`readOwnerSet`, `ownerFingerprint`, the
`addOwner*`/`removeOwnerAtIndex` encoders, `createWalletManagementApi`) is the reference client.
In practice you rarely drive these endpoints by hand: wallet-kit, below, packages the whole
management flow as a headless controller, and the Stock Wallet and wallet-byo are built on it.

### Member invites (security level 1)

Adding a passkey is a real-time ceremony by default (level 0): the user's two devices are online
together and the user compares a fingerprint on both. An organisation whose wallet is shared by its
team cannot always do that: a member registers with your app, and the wallet's admin may not be
reachable for days. Member invites (level 1) let the admin invite the member from your app, and
approve the member's passkey later. A Giano platform admin turns them on for your tenant on request
(`memberInvites`); they are off otherwise.

**The flow:**

1. Your app asks the signed-in admin to invite a member, from a user gesture:

   ```ts
   const { inviteUrl, expiresAt } = await provider.inviteMember({
     label: "Maria (maria@example.com)", // display only: what the admin sees
   });
   ```

   The wallet shows the admin your origin and the label, with what approving means. On confirm, it
   resolves with the link. It rejects with `4200` (`data.reason: "invites-not-enabled"`) when your
   tenant does not allow invites, `4001` when the admin declines, `4100` when your app is not
   connected or the wallet is signed out, and `-32602` when the label is not 1 to 120 characters of
   text without control or formatting characters.
2. **Your app delivers `inviteUrl` to the member**, for example by email. It is
   `https://<wallet origin>/#invite=<token>`. The token alone identifies the invite, on your wallet
   origin only, and it is single-use. Treat it like a password-reset link: send it to the member
   only, do not log it, and do not pass it to analytics. The passkey must be created on the wallet
   origin, so if your email links to a page of your own, that page must send the member on to
   `inviteUrl` with the fragment intact, and carry the token in a fragment itself, never in the
   query string (`https://app/go?to=<inviteUrl>` puts it in server logs and the `Referer` header).
   Keep analytics and third-party scripts off that page: they can read `location.href`, fragment
   included. Your backend, your email provider and its logs hold the token until it is used, so
   keep them to the access you give password-reset links.
3. The member opens the link and creates a passkey. It stays inert: not an owner, not able to sign
   in. Their screen shows its fingerprint and that it waits for the admin. The device that created
   the passkey remembers the invite, so the member can close the page and open the link again
   later on that device. Opened anywhere else, a link already used says so, and tells the member to
   warn the admin.
4. The next time the admin opens Manage, they see the member under **Pending members**, with your
   label, the device, browser and passkey provider it was set up on, and its fingerprint. Approving
   signs `addOwnerPublicKey` with the admin's passkey on every network, sponsored as wallet
   management. The admin can also decline it, or cancel an invite no one has used. Your app can take
   the admin straight there: see "Open the pending members" below.
5. The member signs in with their passkey, to the admin's wallet.

**Open the pending members.** When your app knows that a member may be waiting, for example from an
email you sent the admin, open only that part of the wallet, from a user gesture:

```ts
await provider.reviewPendingMembers(); // takes nothing, resolves with nothing
```

One member waiting opens their review at once, several show a list, and none says so. Invites no one has
used are not shown: the admin cancels those from Manage. An admin who is signed out signs in first, and
your app does not have to be connected. Like `openWalletManagement()`, it takes no arguments, an invite's
id included, and resolves with no data when the admin closes the screen (WM-39, WM-40). It rejects with
`4001` when they close the window, and with `4200` when the wallet has no such screen (a wallet UI of
its own that did not enable it). An older wallet release rejects it too, as an unknown request. In both
cases, offer the management interface instead, **from a new click**: the first call has used the user
gesture, and the browser usually blocks a popup opened from your `catch` (`POPUP_BLOCKED`).

```ts
try {
  await provider.reviewPendingMembers();
} catch (error) {
  if (error.code === 4001) return; // the admin closed the window
  showManageButton(); // its click handler calls provider.openWalletManagement()
}
```

**What your app learns:** the link and its expiry. Not the owner set and not the names. Holding the
token, your app can also read the invite's state (`open`, `waiting`, `approved`, `declined` or
`expired`) from `POST /v1/wallet/pending-additions/invite/status`, as the member's screen does, and
whether the fingerprint check is on.

**Identity:** an approved member's passkey is a credential of the wallet's user, so `/v1/me`
returns that user's `externalUserId` for every member. The member's passkey is named after your
label, which is how members of one wallet are told apart. Their password manager shows it as
`<brand> · <label>`, so an email in the label becomes visible there.

**The risk you accept.** At level 1 the admin approves without the live fingerprint comparison of
level 0. Whoever uses an invite link before the member, for example from a forwarded email or a
compromised inbox, puts their own passkey in front of the admin, and becomes an owner with full
control of the wallet if the admin approves it. Mitigations: invites are single-use (the real
member, opening a link someone else used, is told so and asked to warn the admin), expire, can be
cancelled, and show the device and fingerprint at approval. An invite no one used expires after
your tenant's lifetime (7 days by default). Once a passkey is set up, the deadline restarts, so a
member can wait up to twice the lifetime for approval. Removing a passkey or revoking the admin's
sessions closes the admin's open invites. Tell your admins to confirm the fingerprint with the
member by another channel, such as a call, before approving.

**Without the fingerprint check.** If your admins will not make that call, a Giano platform admin can
turn the check off for your tenant (`memberInvites.fingerprintCheck: false`). It is on by default, and
your app cannot change it. With it off, the member's screen shows no fingerprint and only says that it
waits for approval, and the admin's review shows none either. The admin still sees your label, the
device, browser and passkey provider, when the passkey was set up, and a warning that approving gives
full control, and still approves with their own passkey.

What you accept: anyone who gets the link before the member can submit their own passkey. With the
check, the admin can notice, because the fingerprints differ. Without it, nothing on the admin's screen
says so, and approving gives that person full control of the wallet. Ask for it only if you trust how you
deliver the links: your email provider, its logs and the member's inbox. What still protects you: a link
works once, expires, can be cancelled, and adds nothing until the admin approves. A member whose link was
already used is told to warn the admin. Adding a device in real time (level 0) always keeps its
fingerprint comparison.

**For a bring-your-own wallet**, the same steps are `POST /v1/wallet/pending-additions` with
`{ kind: "invite", label }`, `GET /v1/wallet/pending-additions?kind=invite`, the claim and fill
endpoints with `{ inviteToken }`, `POST /v1/wallet/pending-additions/invite/status`, and the
existing complete and decline endpoints. `/v1/me` tells the admin's screen whether to show the
fingerprint (`tenant.memberInvites.fingerprintCheck`), and the status endpoint tells the member's. wallet-kit packages them: the host answers
`giano_inviteMember`, and the management controller has `createInvite`, `startApproveInvite`,
`cancelInvite` and `joinFromInvite`, with the admin's waiting invites in `state.pendingInvites`. To
answer `giano_reviewPendingMembers`, see `pendingMembers` in `packages/wallet-kit/README.md`.

### Transaction descriptions on the review screen

The wallet explains a transaction in words before asking for a passkey — "Send 10.5 USDC to
0x1234…abcd" — from the **transaction display mappings** your tenant publishes: one ERC-7730
descriptor per contract, through the admin API (`PUT /v1/admin/tx-mappings/:contract?chainId=`, full
replace, validated on write; `GET`, `DELETE`, `/history` alongside). Publish one for every contract
your dApp calls; without it the wallet falls back to a generic ERC-20 / ERC-721 reading when the
selector matches (visibly flagged as unverified), and otherwise tells the user plainly that it cannot
explain the call and shows the raw data. The full how-to, a worked descriptor and the validation
error shape are in [`DEVELOPER-GUIDE.md` §5.8](./DEVELOPER-GUIDE.md#58-transaction-display-mappings-what-users-read-before-they-sign).

### Private reads on a Silent Data chain

On a Silent Data chain the RPC hides private state. It runs an unsigned `eth_call` from a random
address, so a contract that checks `msg.sender` (a private token's `balanceOf`) refuses it. It
answers a private read only when the request is signed for the account that may see it. A Giano
wallet signs with a passkey, so it cannot sign every read. Instead it approves a short-lived
delegate key once, and that key signs each read. The reference code is
`services/custom-example/src/lib/signed-reads.ts` (viem only); its private token card uses it
exactly like this:

```ts
import { createPublicClient, erc20Abi } from 'viem';
// A copy of services/custom-example/src/lib/signed-reads.ts.
import { SignedReader } from './signed-reads';

// One reader per chain and connected wallet. Its first approval asks the wallet for one
// personal_sign (one passkey prompt), which approves a delegate key for 1 hour.
const reader = new SignedReader({
  chainId: chain.id,
  wallet: account,
  personalSign: (message) =>
    provider.request({ method: 'personal_sign', params: [message, account] }),
});
const privateClient = createPublicClient({ chain, transport: reader.transport(rpcUrl) });

// In the click handler: approve first, then read. approved() prompts only when no
// delegate is valid; otherwise it returns at once.
await reader.approved();
// The RPC runs this call with `from` set to the wallet, so only the holder gets an answer.
const balance = await privateClient.readContract({
  address: privateToken, abi: erc20Abi, functionName: 'balanceOf', args: [account], account,
});
```

- **What the wallet signs.** The ticket is `{ expires, ephemeralAddress }`, with `expires` in
  RFC 3339. The dApp passes `keccak256(chainId + JSON.stringify(ticket))` to `personal_sign` as a
  `0x` hex string, so the wallet signs those 32 bytes. The RPC checks that signature with ERC-1271
  on the wallet.
- **What each read carries.** `x-signer-swc` (the wallet), `x-signer-swc-type: giano`,
  `x-delegate` (the ticket JSON), `x-delegate-signature` (the wallet's approval), `x-timestamp`,
  and `x-signature`: the delegate key's EIP-191 signature of `chainId + body + timestamp`, over
  the exact HTTP body.
- **The wallet must be deployed.** ERC-1271 needs the wallet's code, so a counterfactual wallet
  cannot sign reads. Its first transaction deploys it.
- **Expiry.** The RPC refuses a ticket that expires more than 12 hours ahead. The reader uses
  1 hour, and the first read within a minute of the expiry asks the wallet for a new approval.
- **Approve before the read.** Call `await reader.approved()` before each signed read. The
  transport signs inside viem's request, which viem cancels after the HTTP transport's timeout
  (10 s by default). Without a prior approval the transport still asks the wallet, but a user who
  takes longer than the timeout on the passkey prompt gets a `TimeoutError` while the popup is
  still open. After `approved()`, the transport only signs in memory.
- **Start the approval from a click.** The approval opens the wallet's popup, and the browser
  opens it only right after a click. So start a read that may need an approval (the first read,
  or one near the expiry) directly from a click, before any other request. A read that waits for
  a transaction or another request first fails with `POPUP_BLOCKED`. The demo reads again after a
  send only while `reader.delegate` is set.
- **Drop the reader when the session ends.** The reader holds an approved delegate key, valid for
  up to 1 hour. Drop it when the wallet's session on that chain ends or changes account, so a new
  session asks for a new approval.
- **What outsiders see.** An unsigned read of a balance, or a read signed for the wallet of another
  account's balance, is refused. An unsigned read of a transaction returns placeholders for its
  calldata, sender and value. The bundler answers `eth_getUserOperationByHash` with `null` for such
  a transaction; the user operation receipt still answers.
- **What the operator sees.** Before inclusion, the bundler and wallet-api hold each user
  operation's calldata (recipients, amounts). The Giano operator therefore sees what the chain
  hides from outsiders, as with any ERC-4337 bundler.

### Building your own wallet interface: wallet-kit

`@appliedblockchain/giano-wallet-kit` is the package a **wallet origin** is built from — Giano's
stock `wallet-web` and the bring-your-own reference (`e2e/wallet-byo`) are both consumers, so a
tenant's wallet and Giano's are the same logic behind different pixels (WK-30…WK-33). The kit is
**headless**: it owns the orchestration and emits state and actions; every pixel, every string of
copy and the framework choice stay yours. The full API contract with usage examples is
[`specs/WALLET-SDK-SPECS.md`](./WALLET-SDK-SPECS.md); this is the shape of it:

| Surface | What it gives you |
|---|---|
| `loadWalletConfig()` / `resolveWalletConfig({ raw })` | Validated `WalletConfig` — fatal, field-named errors; the single-chain shorthand and the `chains` list both accepted; the permissive test paymaster refused in production builds unless opted in (WK-05, WK-06) |
| `createWalletRuntimes(config)` | Per-chain runtimes (read client, bundler, fee estimation, paymaster hooks, provider, `checkSponsorship` pre-flight, `describeTransaction` human-readable summary), built lazily, memoised, over **one** shared wallet-api session (WK-01…WK-05) |
| `createWalletHost({ runtimes, config, walletVersion })` | The popup transport wired with origin pinning, chain negotiation and the consent gate; the pending request is subscribable state with `approve()`/`reject()` — a rejection becomes EIP-1193 `4001`; only an origin the user connected can read or use the account, others get `[]` / `4100` (WK-08…WK-12, WK-34) |
| `createManagementController({ runtimes, config })` | The whole of wallet management as a headless state machine: the owner set read from the chain, rename, add (this device / second device / EOA), remove, claim — every ordering invariant held inside (WK-16…WK-21) |
| `@appliedblockchain/giano-wallet-kit/react` | `WalletHostProvider`, `usePendingRequest()`, `useManagement()` — the same core as hooks; optional, the core is framework-free (WK-22, WK-23) |

A complete framework-free wallet origin is the config, the runtimes, the host, and a render
function per request kind:

```ts
import { loadWalletConfig, createWalletRuntimes, createWalletHost } from '@appliedblockchain/giano-wallet-kit';

const config   = await loadWalletConfig();                 // or resolveWalletConfig({ raw: yourShape })
const runtimes = createWalletRuntimes(config);
const host     = createWalletHost({ runtimes, config, walletVersion: '1.0.0' });

host.requests.subscribe((pending) => {
  if (!pending) return renderIdle();
  switch (pending.kind) {
    case 'connect':     return renderConnect(pending);      // → pending.approve() / .reject(); see pending.connect below
    case 'transaction': return renderReview(pending);       // gate approval on runtime.describeTransaction(tx) AND runtime.checkSponsorship(tx)
    case 'sign':        return renderSign(pending);
    case 'manage':      return renderManagement(pending);   // mount createManagementController(...)
    case 'invite':      return renderInvite(pending);       // params: { label }
    case 'refusal':     return renderRefusal(pending);      // not consent: why the wallet refused; approve() or reject() closes it
    default: {
      const unhandled: never = pending.kind;                // a kind added in a later release fails to compile here
      return unhandled;
    }
  }
});

host.start();
```

Switch over `pending.kind` exhaustively, as above. A chain of `if`s compiles when a release adds a
kind, and the new kind then falls through to whatever your last branch renders: a `refusal` shown
as a signature request, say.

- **`refusal`** is not a request for consent. The wallet refused a request the user already
  approved, and tells the user why before the application hears of it. Its `params` are a
  `RefusalNotice`; today the one reason is `not-an-owner-on-chain`, a passkey that is not an owner
  of the wallet on the session's chain. Show the reason with a single close button; `approve()` and
  `reject()` both just close it, and the application then gets EIP-1193 `4100` with
  `data.reason: "not-an-owner-on-chain"`.
- **`pending.connect`** says what the connect's buttons do (`ConnectOffer`). Under a session,
  `primary: "session"` continues with the session's passkey, and the alternative,
  `"other-passkey"`, signs in with any passkey the device holds and **replaces the session**: word
  it so the user knows they leave the current wallet (stock wallet-web: "Use another passkey").
  Every application connected to the previous wallet then has to connect again.

What the kit holds **by construction**, so you cannot get it subtly wrong: fees are resolved
before the paymaster hooks run (`AA34` otherwise); the sponsorship pre-flight precedes consent and
therefore the passkey prompt; one chain per session, negotiated in the handshake; one shared
wallet-api injection; in management, the chain is written before the registry binds, the removal
index is re-read per chain immediately before use, the cross-device fingerprint is recomputed from
the key as received, and the last owner cannot be removed. The kit ships **no user-facing copy**:
refusals and flow errors carry machine-readable reasons (`SponsorshipRefusalReason`,
`AddressInputError`, claim error codes) that your UI keys its own wording off.

The kit adds no privileged path: it is a thin layer over `giano-wallet-core`,
`giano-wallet-transport` and the documented endpoints above, which remain directly drivable
(WM-60) and directly exercised by the wallet-api's own integration suite (WK-29).

### Passkeys and user verification

Giano requires **user verification** (BR-37): every passkey signature must carry the UV flag, which
the authenticator sets only after checking a PIN, biometric or device passcode. The wallet-api
rejects registration, sign-in and owner-addition responses without it, and the wallet contract
(release v2 onward) rejects any passkey signature without it. What this means for you:

- **Supported authenticators** are those that verify the user, for example iCloud Keychain, Google
  Password Manager, Windows Hello, a phone over the cross-device QR flow, and FIDO2 security keys
  **with a PIN set**. U2F-only keys, and FIDO2 keys without a PIN on platforms that cannot prompt for one (iOS
  Safari), cannot be used.
- `BaseCredentialInfo.userVerification` accepts only `'required'`. A bring-your-own wallet cannot
  ask for less; it would only move the refusal from the browser to the server or the chain.
- **Adding a passkey owner directly on chain** (`addOwnerPublicKey`, outside the wallet-api's add
  flow) is your responsibility: the contract cannot tell whether that key's authenticator can verify
  the user, and an owner that cannot will never produce a valid signature.
- Some password-manager extensions report UV without verifying anyone. No verifier can detect
  this; it is an accepted residual risk.

Background, evidence and threat model: [`docs/G4-WEBAUTHN-USER-VERIFICATION.md`](../docs/G4-WEBAUTHN-USER-VERIFICATION.md)
and the [G4 report](https://claude.ai/artifact/KDXpKqiifSnZTCpjA3ecEa).

## 10. Upgrade runbook

All artifacts share one version (Changesets fixed mode). Upgrade order: **wallet-api
(with migrations) → wallet-web → connector**; roll back in reverse. Never run wallet-web or the connector newer
than the wallet-api. Full policy: `COMPATIBILITY.md`.

**Exception, 10.0.0 (open-registration tenants only).** From 10.0.0, wallet-api no longer tells a
caller without the tenant's admin key whether an external user id exists, nor its credential ids
([§6](#6-tenants)). A wallet built on wallet-kit or wallet-core 9.9.0 or older relies on that
answer, and against wallet-api 10 on an open-registration tenant it fails in two cases, each after
creating a passkey that registration then refuses (`409 already-registered`): "create a new
account" on a device that already has one, and a connect with no choice by a returning user who
has no session. A first wallet on a new device, a sign-in with an existing passkey and a connect
with a session keep working. Wallets on 10.0.0 work against both an older and a newer wallet-api.
So for this release, **upgrade the wallet first** (wallet-web, or your own wallet's wallet-kit and
wallet-core), **then wallet-api**. `/v1/version` and the demo's version-skew check compare the
connector with wallet-api and do not see a wallet that is older than wallet-api. Tenants with
closed registration are not affected.

## Quick start (local)

```bash
# pre-baked E2E stack (instant-boot devnet, contracts included) — its init
# one-shot creates TWO tenants:
# "stock" (Giano's wallet-web at wallet.localhost) and "byo" (BYO Wallet,
# served host-side via `pnpm --filter @appliedblockchain/giano-e2e wallet-byo`).
# --profile portless adds the relay that lets those addresses omit a port; the names
# themselves come from `pnpm -F @appliedblockchain/giano-e2e portless:up` (see e2e/README.md).
docker compose --profile portless -f deploy/docker-compose.e2e.yml up --build
# or the from-source dev stack (postgres + anvil + bundler + wallet-api; run wallet-web
# separately with `pnpm --filter @appliedblockchain/giano-wallet-web dev`):
docker compose -f deploy/docker-compose.dev.yml up --build
```

### Passkey device suggestions

A wallet operator can set `GIANO_PASSKEY_DEVICE_PREFERENCE=prefer-mobile` on the
stock wallet container, or `passkeyDevicePreference: "prefer-mobile"` in a custom
wallet-kit configuration. This suggests WebAuthn's hybrid phone flow for
registration, sign-in, and approvals. The browser/OS may ignore it. It neither
requires a phone nor changes which credentials can authorize the wallet.

The setting belongs to the wallet origin. Applications using the connector do
not pass a device preference and receive no new authenticator metadata. No
connector upgrade or pin change is needed. Set `browser-default` or omit the
setting to restore normal browser choice. Current-device and claim-device
passkey enrollment remains unhinted; owner approval still uses the preference.

The hint is sent whatever device the user is on, because detecting a phone would mean UA sniffing. On a phone, the browser may offer another device first; the phone's own passkey stays selectable. If most of your users are on phones, keep `browser-default`.
