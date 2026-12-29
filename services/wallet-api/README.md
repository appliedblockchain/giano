# giano-wallet-api

Backend service for Giano passkey smart wallets: server-side WebAuthn ceremonies
(@simplewebauthn), PostgreSQL-backed credentials and sessions, and a policy-enforcing
ERC-4337 user-operation relay. Distributed as `ghcr.io/appliedblockchain/giano-wallet-api`.

**Multi-tenant**: one wallet-api instance (one Postgres, one bundler, one chain) serves many
client projects. Every tenant owns its wallet origin, and that origin's host is the tenant's
WebAuthn RP ID — 1:1 (`specs/DEVELOPER-GUIDE.md` §1). The origin may serve Giano's stock
wallet-web UI or a UI the tenant built itself; both are the same architecture. Tenants are
created and managed only by Giano's platform admins at runtime, through `/v1/platform/*` (the paymaster
console's Platform area; only where the environment has a console host) — no redeploy. The
platform admins are rows too, in the `platform_admins` table, and add and remove each other the same way. The
service boots fine with no tenants. `TENANTS_SEED` is retired and no longer read.

**Init step.** `node dist/init.js` (`src/init.ts`) runs to completion before the API everywhere — an
`init` service in every compose file, an init container on AWS — and the API runs with
`RUN_MIGRATIONS=false`. It applies migrations; writes the environment's bootstrap platform admins
(`src/environments.ts`) **only into an empty `platform_admins` table**; and, on local compose stacks only,
creates the `TENANT_FIXTURES` tenants (insert-only). Anywhere else it refuses `TENANT_FIXTURES`
(`specs/PLATFORM-ADMIN-SPECS.md` §4.1, §9).

## Security model

- **Tenant ≡ wallet origin ≡ RP ID.** Ceremony requests resolve their tenant from the
  `Origin` header — authoritative because WebAuthn independently verifies the ceremony ran on
  that origin (`clientDataJSON.origin` must match the tenant's `expectedOrigins`). The
  browser itself refuses to surrender one tenant's passkey to another's origin, and the
  server tenant-scopes every lookup on top of that; cross-tenant rejections are alertable
  (`giano_cross_tenant_rejections_total`).
- **Identity always comes from the session.** No endpoint accepts a user id in the URL or an
  unauthenticated body (the old demo's storage API accepted any `userId` — that model is gone).
  Sessions are opaque 32-byte bearer tokens; only their sha256 hash is stored. A session is
  scoped to its tenant and rejected on any other tenant's origin.
- **Challenges are single-use and tenant-bound**, consumed atomically (`UPDATE … WHERE
  consumed_at IS NULL AND expires_at > now() RETURNING *`), so replay loses even under
  concurrency — and a challenge issued for one tenant cannot be redeemed on another.
- **The EntryPoint is never taken from a request.** The Relay computes the User Operation hash itself
  against the configured EntryPoint/chain and submits only to the configured bundler.
- **Every relayed op passes a policy pipeline** (see [Relay policy](#relay-policy)) — sender
  must match the session credential's wallet, gas/fee caps, target and paymaster allowlists —
  and every rule's verdict is persisted as an audit row, accepted or rejected. Each chain's caps and
  allowlists live in the database and are edited in the console; `GIANO_CHAINS` and the `USEROP_*`
  env vars override them per field; each tenant's `policy` jsonb applies on top, and each tenant has
  its own relay rate limit.
- **Registration is closed by default** (per-tenant `openRegistration: false`): the client
  project's backend requests ceremony options server-to-server with one of the TENANT'S OWN
  `adminKeys` bearers (stored sha256-hashed), binding wallet registration to its own
  authentication. Admin keys resolve to their tenant — no key can touch another tenant's data.
- **Registration proves no possession of the key.** Attestation is `none`, so the client chooses
  the public key it registers. A key or wallet already registered on the tenant is refused
  (`409 key-already-registered`). On an open-registration tenant, where nobody vouches for the
  request, a key or wallet bound on **another** tenant is refused too, with the generic
  `400 verification-failed` and a count in `giano_cross_tenant_rejections_total{kind="registration"}`:
  otherwise anyone could get a session there whose wallet is someone else's. A closed-registration
  tenant may register such a key, because its backend vouched for the request with its admin key.

## Relay policy

Before an operation sent to `POST /v1/userops` or `eth_sendUserOperation` on `/v1/bundler/:chainId`
reaches the bundler, `evaluatePolicy` (`src/services/userop-policy.ts`) runs every rule below and
records each verdict on the operation's `userop_log` row. The first failed rule is the refusal
reason; each failure is counted in `giano_userop_policy_rejections_total{rule,tenant,chain}`.

It protects three things: **the shared bundler and its executor balance** (every tenant's operations
go through one bundler, which simulates each and fronts the gas), **each tenant** (its users must not
spend through paymasters or at targets it did not choose, or bill another tenant), and **Giano as an
operator** (it must be able to show what it relayed and why, and never relay for a wallet other than
the session's). It is not there to restrict what a wallet does with its own funds; a tenant that
wants that sets allowlists. It is also not the sponsorship check (`src/services/sponsorship-rules.ts`),
which decides whether a tenant pays.

The policy protects the bundler only from callers that come through wallet-api. giano-bundler does
not trace validation and asks its callers for nothing by default, so anything else that can reach
its port skips every rule below. Keep the bundler reachable from wallet-api alone, and set
`BUNDLER_AUTH_TOKEN` on both services where other workloads share the network
([bundler README, Access control](../bundler/README.md#access-control)). The bundler keeps one rule
of its own, `factory-binding`, from the same chain document.

| Rule | Threat it addresses |
| --- | --- |
| `chain-policy` | A chain whose stored policy no longer parses, or (production) has a field nothing decides, would otherwise be relayed under fallbacks nobody chose. Fails closed: every operation on that chain is refused, and the relay logs an error, until a platform admin fixes it in the console (*Relay policy*). Other chains are unaffected |
| `tenant-policy` | A stored tenant policy that no longer parses would otherwise fall back to the deployment defaults and open the tenant's allowlists. Fails closed: every operation of that tenant is refused, and the relay logs an error, until the row is fixed |
| `sender-binding` | Operator liability: relaying, under a session, an operation for a wallet that is not the session's |
| `factory-binding` | Tenant cost: initCode runs in validation, before any allowlist sees the operation, so a factory other than the chain's Giano factory (for example a wrapper that runs its own code and then forwards to the anyone-callable `createAccount`) would run arbitrary code on the tenant's sponsorship. Passes when the op has no factory |
| `call-gas-cap` | Bundler griefing and tenant cost: an execution limit large enough to tie up an executor or be charged the unused-gas penalty |
| `verification-gas-cap` | Bundler griefing: expensive validation, which the bundler simulates before it knows it will be paid |
| `pre-verification-gas-cap` | Tenant and user cost: overpaying the bundler for calldata (on OP Stack chains it also carries the L1 data fee, hence the generous 10M default) |
| `paymaster-verification-gas-cap` | Bundler griefing: the paymaster's validation is simulated too. Passes when the op has no paymaster |
| `paymaster-post-op-gas-cap` | Tenant cost: the postOp limit is reserved from the paymaster's deposit at the op's fee. Passes when the op has no paymaster |
| `max-fee-cap` | Tenant and user cost: a fee far above the chain's market price. Per chain (below), so it can fire on an L2 |
| `priority-fee-cap` | Tenant and user cost: a tip far above the chain's market, paid to the bundler |
| `target-allowlist` | Tenant: its users calling contracts it did not choose. Decoded from `execute`/`executeBatch`; undecodable calldata is refused when a list is set |
| `paymaster-allowlist` | Tenant and operator: an operation paid by a paymaster the tenant did not choose |
| `sponsored-tenant-match` | Tenant: an operation that bills another tenant's sponsorship balance (defence in depth; the Sponsorship Approval already binds the tenant) |

**Not checked on its own: `factoryData`.** `factory-binding` pins the factory to the chain's Giano
factory and `sender-binding` pins `sender` to the session's wallet; the EntryPoint refuses `initCode`
that does not deploy exactly `sender` (AA14) and ignores it for a sender that already has code, so
`factoryData` can only deploy the session's own wallet. Its size is bounded by
`pre-verification-gas-cap` and the request body limit. EIP-7702 initCode (`0x7702…`) is refused by
the request schema. The sponsorship service (`/v1/paymaster`) refuses any other factory as well.

**Each chain's policy is in the database.** The table `chain_relay_policy` holds one row per chain:
its caps and allowlists, a version and who changed it last. Platform admins edit it in the console's
*Relay policy* tab, or with `PUT /v1/platform/chain-policies/:chainId` (`If-Match` on the version);
every write is in `chain_relay_policy_history`. The relay reads the row for each operation, so an
edit applies at once on every replica.

**Seeded with safe defaults.** When wallet-api starts it writes a row for every served chain that has
none, and never touches an existing one:

| Field | Seed |
| --- | --- |
| `maxCallGas`, `maxVerificationGas` | 5,000,000 |
| `maxPreVerificationGas` | 10,000,000 (on OP Stack chains it also carries the L1 data fee) |
| `maxPaymasterVerificationGas`, `maxPaymasterPostOpGas` | 1,000,000 (`maxPaymasterPostOpGas` is refused below 100,000, the paymaster's own post-op minimum) |
| `maxFeePerGas`, `maxPriorityFeePerGas` | wallet-api's value for the chain (`src/services/chain-fee-caps.ts`: 300/20 gwei on Ethereum, 500/50 on Sepolia, 10/1 on OP Mainnet, Base and Base Sepolia); not set for any other chain |
| `allowedTargets` | `"any"` |
| `allowedPaymasters` | the chain's own Giano sponsorship paymaster; not set for a chain without one. An operation with no paymaster always passes this rule |

If the seed cannot be written, wallet-api does not start.

**The paymaster seed is stricter than before, in every deployment class.** An unset
`USEROP_ALLOWED_PAYMASTERS` used to allow any paymaster outside production; now the seed allows only
the chain's own Giano paymaster, which in the single-chain shorthand comes from the contracts registry
even when `SPONSORSHIP_PAYMASTER_ADDRESS` is unset. A deployment that sends operations through any
other paymaster has them refused under `paymaster-allowlist` after the upgrade. That includes the
permissive test paymaster: wallet-web's `test-paymaster` mode (selected by `GIANO_PAYMASTER_ADDRESS`,
the Helm chart's `config.paymasterAddress`) and `e2e/wallet-byo` with `SPONSORSHIP_MODE=test-paymaster`.
To keep such a deployment working, add the paymaster to the chain's list in the console (Relay
policy), or set `USEROP_ALLOWED_PAYMASTERS` / `walletApi.policy.allowedPaymasters`.

**Where each value comes from.** Per chain and field: the chain descriptor's `walletApi.policy`
(`GIANO_CHAINS`), else the matching `USEROP_*` env var when set, else the stored row. Then the
tenant's `policy`, then its `policy.perChain[chainId]`; later wins. Allowlists are per chain only
(MC-61): a tenant with no `perChain` entry for a chain inherits the chain's.
A tenant's value replaces the chain's rather than narrowing it, so it can widen the chain's policy:
a tenant `perChain` allowlist of `"any"` lets that tenant's operations through to any target or
paymaster on that chain, even where the chain lists only some. This is intended, and the same as an
empty tenant list did before `"any"`: only a platform admin can write a tenant's policy.

**Allowlists are decisions.** Each is `"any"` or a non-empty list of addresses. The tenant and chain
policy APIs refuse an empty list (it reads as "none" but meant "any"); a list stored before that,
or written in a `GIANO_CHAINS` descriptor, reads as `"any"`.

**A field nothing decides.** Outside production it falls back to what wallet-api did before: the
seed's gas caps, a 500 gwei fee cap, any address. The console shows it as a fallback. In production
every operation on that chain is refused under `chain-policy`, naming the field and where to set it,
and wallet-api logs the problem at error level when it starts. A field only an operation with a
paymaster is checked against (`allowedPaymasters` and the paymaster gas caps) refuses only the
operations that carry a paymaster, so a chain seeded without a paymaster keeps relaying unsponsored
operations. A production chain wallet-api has no fee caps for (any chain not listed above) has its
operations refused until a platform admin sets them: check the chain list before a rollout.

**The chain's own paymaster is always allowed** by a stored `allowedPaymasters` list, so a move to a
new paymaster proxy does not refuse sponsored operations. The console shows it in the effective value,
with a note. An override (`GIANO_CHAINS` or `USEROP_ALLOWED_PAYMASTERS`) is applied exactly as set. wallet-api never refuses to start
because of a chain policy or a tenant row: one chain's or tenant's gap must not stop the others.

**Suggested alerts:** any increase of `giano_userop_policy_rejections_total{rule=~"chain-policy|tenant-policy"}`
or of `giano_sponsorship_unavailable_total{cause="chain-policy"}` (a chain's or a tenant's relay is down;
while a chain's policy is not usable, sponsorship refuses its operations before they reach the relay); `{rule=~"max-fee-cap|priority-fee-cap"}` by chain (a cap below the
market, or a client bug); `{rule="pre-verification-gas-cap"}` by chain on OP Stack chains (see
below); a spike of any other rule (probing).

**The 10M `pre-verification-gas-cap` is not measured on OP Stack chains.** There the bundler adds
the L1 data fee to `preVerificationGas` as `l1Fee / L2 gas price`, so the value rises without bound as
L2 gas gets cheaper: at an L2 price of a few thousand wei and an L1 fee around 1e10 wei it passes
10M. The relay then refuses an operation the bundler estimated, at send time. Alert on any
`giano_userop_policy_rejections_total{rule="pre-verification-gas-cap"}` on OP Mainnet, Base or Base
Sepolia; if it fires, raise the cap for that chain in its descriptor (`walletApi.policy`) until
per-chain defaults are measured.

## Sponsorship fee bounds

The relay's caps above are static, and far above normal fees on purpose. They are not enough for
sponsorship. A sponsored operation need not pass through Giano's bundler: anyone may hand it to the
EntryPoint and name themselves beneficiary. The EntryPoint then pays the beneficiary, from the
paymaster's deposit, `gas × min(maxFeePerGas, base fee + maxPriorityFeePerGas)`, with
`preVerificationGas` paid in full. The base fee is burned and the rest is the beneficiary's. With
the static caps alone, a session holder could ask for an operation with the priority fee at the cap
(20 gwei on Ethereum, 1 gwei on an OP Stack chain) or `preVerificationGas` at 10,000,000, bundle it
themselves and keep nearly the tenant's whole per-transaction cap. A wallet-management operation
needs no allowlisted target for that.

So `pm_getPaymasterData` also compares what it is about to sign with the chain's live state
(`src/services/fee-sanity.ts`), after the relay caps (`relay-gas-caps`) and before anything is
reserved. `pm_getPaymasterStubData` signs nothing and is not held to them.

| Rule | Refuses |
| --- | --- |
| `fee-sanity` | On a chain with a base fee: `maxFeePerGas` above `SPONSORSHIP_FEE_MARGIN_PERCENT` of the latest base fee plus the priority bound, or a priority fee above that bound. The bound is the larger of `SPONSORSHIP_FEE_MARGIN_PERCENT` of the node's `eth_maxPriorityFeePerGas` and `SPONSORSHIP_MIN_PRIORITY_FEE_CAP_WEI`. A priority fee above the bound still passes when `maxFeePerGas` is at most the base fee plus the bound: that is a wallet with the gas price in both fields, and the bundler's share is the same. On a chain with no base fee: either field above the margin on `eth_gasPrice`. On a chain whose node reports no charge at all (base fee 0, suggested tip 0, or a gas price of 0): any fee above 0 |
| `pre-verification-gas-sanity` | On a chain that is not OP Stack: `preVerificationGas` above `SPONSORSHIP_PVG_MARGIN_PERCENT` of what an operation of its size needs (the ERC-4337 reference formula, every byte counted as non-zero, room for a 2048-byte signature). About 246,000 for a token transfer, where giano-bundler asks about 77,000. Not applied on OP Stack, where `preVerificationGas` also carries the L1 data fee: the relay's cap alone applies there |

Both refuse with the existing `cost-exceeds-cap` (`-32006`), so a wallet needs no new reason; the
rule name is in `data.ruleResults` and in the decision record. The chain's fees are read through its
`rpcUrl` and kept for 5 seconds. If they cannot be read the request is refused with
`temporarily-unavailable` (`-32011`, retryable): the bound is never skipped.

The defaults do not refuse the published wallets. They price an operation as viem does (1.2 × base
fee + the suggested tip), read through this service's own read relay from the same node, just
before they ask for sponsorship. A wallet that reads its fees from another provider can see a
higher tip suggestion than this node's: raise `SPONSORSHIP_MIN_PRIORITY_FEE_CAP_WEI` (or the margin)
if `giano_sponsorship_decisions_total{reason="cost-exceeds-cap"}` rises for honest traffic.

**What this leaves.** Whoever bundles a sponsored operation is still paid for it at a sane price.
Per operation they keep at most the priority bound on each unit of gas the operation really uses,
plus the whole price (`base fee + priority bound`) on the part of `preVerificationGas` that is above
their real cost. Two examples, with the defaults:

- Ethereum at a base fee of 1 gwei and a suggested tip of 0.05 gwei (priority bound 0.25 gwei): a
  token transfer's `preVerificationGas` is held to about 246,000, worth about 0.0003 ETH at 1.25
  gwei. The static caps allowed 10,000,000 gas at 21 gwei, 0.21 ETH, so in practice the tenant's
  whole per-transaction cap.
- Base at a base fee of 0.01 gwei and no suggested tip (priority bound 0.001 gwei, the floor):
  `preVerificationGas` is held to the relay's 10,000,000 only, worth about 0.00011 ETH at 0.011
  gwei. The static caps allowed about 0.01 ETH (1.01 gwei).

An operation that really burns gas up to the relay's gas caps (about 12 million) adds the priority
bound on that gas: 0.003 ETH in the first example, 0.000012 ETH in the second. Removing what
remains needs a control in the paymaster contract (a bundler or beneficiary restriction), which is
a contract release.

## Sponsorship signer

One key signs the sponsorship authorisations of every chain. A platform admin can store it in the
database (`sponsorship_signer`, migration 0019; openspec change `hsm-signing-keys`): its kind (`local` or
`hsm`), for `hsm` its AWS KMS key ARN, and its address. No private key is ever stored: a `local` signer
signs with the key in this process's environment, and only when that key has the stored address.

- **The stored signer first, then the environment's.** For each request, wallet-api signs with the stored
  signer when there is one, otherwise with the signer `SPONSORSHIP_SIGNER_KEY_REF` names, and otherwise
  refuses sponsorship. The format of that variable gives the kind: a KMS key ARN is `hsm`, and a 32-byte
  hex private key is `local`. wallet-api never writes the signer at boot: only a switch writes it, so an
  upgraded deployment keeps its key with no step.
- **Once stored, the stored signer decides.** `SPONSORSHIP_SIGNER_KEY_REF` no longer changes which key
  signs. When it names another key, wallet-api logs a warning at boot with both. A platform admin
  switches the signer in the console (*Sponsorship signer*), through the routes below; every replica uses
  the new signer from its next request, with no restart. The first switch's history entry records the
  environment's signer as the signer before it.
  A stored `local` signer still needs the same local key in `SPONSORSHIP_SIGNER_KEY_REF`: if that key
  changes, wallet-api refuses sponsorship until a platform admin switches.
- **Self-hosted installs follow the same rule.** With its own admin app (`GIANO_CONSOLE_DOMAIN`), a
  Self-Hosted Deployment switches in the console. While no signer is stored, it can rotate its key by
  changing `SPONSORSHIP_SIGNER_KEY_REF` and rolling wallet-api, as before.
- **Except in a TEE.** With `GIANO_KEY_CUSTODY=tee`, each replica signs with the signer its environment
  names, the stored signer is never used or written, and a switch through the API is refused with `409`.
  Otherwise an admin could move the key outside the TEE. If another signer is stored, wallet-api logs a
  warning at boot that it is not used.
- **One key for each request.** A sponsorship request reads the stored signer once (or with none, takes
  the environment's), puts its address in `paymasterData.signer`, and signs with its key. When the key's address differs from the stored one, the
  request is refused with `temporarily-unavailable` and both addresses are logged at error level.
- **The signer set.** With `hsm`, a chain is sponsored only once the signer's address is confirmed in its
  paymaster's signer set (`isSigner`), for the stored signer's version. The background prober checks it on
  every pass; a request that finds no result checks the chain itself.

A switch to a KMS key is checked first: the key must sign a fixed probe digest, and its address must be a
signer on every sponsoring chain that answers (`422` otherwise). A chain that does not answer does not
refuse the switch; the response lists it in `unconfirmedChains`. The view gives the previous signer and
`removableAfter`: the switch time plus 1800 seconds (the largest `SPONSORSHIP_VALIDITY_SECONDS`) plus a
minute. Remove the previous address from the paymasters only after that time, or operations already
handed to a client can fail.

## API

Committed OpenAPI document: [`openapi/openapi.json`](openapi/openapi.json) (drift-checked in CI;
Swagger UI at `/docs` outside production).

| Endpoint | Auth / tenant resolution | Purpose |
| --- | --- | --- |
| `POST /v1/webauthn/options` | `Origin` → tenant; tenant admin key when registration closed | challenge. With the tenant's admin key: also the user's active credential ids, whether the user exists, `auto` resolved by them, and `409 already-registered` for a registration the verify step would refuse. Without it (open registration): the same answer for a known and an unknown `externalUserId`, with `userExists: false`, no credential ids, `auto` as `registration`, an `authentication` challenge bound to no user, and no `409` |
| `POST /v1/webauthn/registration/verify` | `Origin` → tenant (consumes tenant-bound challenge) | verify attestation, derive P-256 key, compute counterfactual wallet, issue session; `409 already-registered` for an existing user who holds an active passkey, and on an open-registration tenant for any existing user (the only place a caller without the admin key is refused for one). On an open-registration tenant a key, or a wallet, that is bound on another tenant is refused with the generic `400 verification-failed` |
| `POST /v1/webauthn/authentication/verify` | `Origin` → tenant (consumes tenant-bound challenge) | verify assertion, issue session |
| `GET /v1/me`, `/v1/me/credentials`, `/v1/me/credentials/:id/public-key` | session (tenant-scoped) | current identity/credentials |
| `POST /v1/wallet/pending-additions`, `GET …/:id`, `…/:id/decline`, `…/:id/complete` | session (the authorising wallet) | open a pending addition bound to the session's wallet (WM-19): a real-time device slot with a 5-minute claim code, or, with `{ kind: "invite", label }` on a tenant whose platform admin turned `memberInvites` on, a member invite reached by a 32-byte token returned once and stored as its hash (openspec `member-invites`); read, decline or cancel it; bind its passkey after the chain confirms the owner |
| `GET /v1/wallet/pending-additions?kind=invite` | session | the user's member invites that are open or waiting for approval, with label, where the passkey was set up, its provider and its public key |
| `POST /v1/wallet/pending-additions/claim`, `…/claim/fill`, `…/invite/status` | `Origin` → tenant; no session; per-IP ceremony rate limit | the new device's side: resolve a claim code or invite token to a `pending-addition` challenge, deposit an inert passkey (no owner, no session), and for an invite read only its state and whether its fingerprint is to be compared |
| `POST /v1/sessions/logout` | session | revoke session |
| `POST /v1/sessions/sign-out-handle` | session | the session's sign-out handle, which the wallet gives to a connected application (openspec `app-sign-out`) |
| `POST /v1/sessions/revoke` | the sign-out handle, as the form field `token`; per-IP rate limit | an application ends that one session on its own sign-out, after RFC 7009: `200` for a valid, unknown or used handle alike |
| `POST /v1/userops` | session; per-tenant policy; rate limit per user and per tenant | policy-checked relay to the bundler |
| `POST /v1/bundler/:chainId` | session; per-tenant rate limits, and the per-user submission limit | JSON-RPC bundler facade for wallet origins: `eth_sendUserOperation` through the same pipeline as `/v1/userops`, `eth_estimateUserOperationGas` bound to the session wallet, receipts forwarded, `eth_chainId`/`eth_supportedEntryPoints` answered locally — so no bundler is ever browser-reachable |
| `POST /v1/rpc/:chainId` | `Origin` → tenant; rate limit per tenant, and per client address where `TRUST_PROXY` is set | JSON-RPC read relay to the chain node (allowlisted `eth_*` reads only) — so a wallet origin needs no node URL and a keyed provider URL never reaches a browser |
| `GET /v1/userops/:hash` | session (tenant-scoped) | relay log/status incl. policy audit |
| `GET /v1/userops/:hash/receipt` | public (deliberately tenant-free), rate-limited per client IP | read-only receipt proxy (the connector's receipt waiting); `{ receipt, chainId }`, with `chainId` the chain the op went to; `{ receipt: null }` for an op this deployment did not relay |
| `GET /.well-known/webauthn` | `Host` → tenant | that tenant's Related Origin Requests document |
| `GET /v1/tenant-config` | `Host` → tenant (the `Origin` is ignored); `404` for a host that is no active tenant | the stock wallet's settings for that tenant: `rpId`, `allowedDappOrigins` and `branding` (`name`, falling back to `rpName`, and `logoUrl`); `Cache-Control: no-store` |
| `GET/POST/DELETE /v1/admin/ror-origins` | tenant admin key | manage the key's tenant's Related Origins |
| `GET/PUT/PATCH /v1/admin/sponsorship` | tenant admin key | the tenant's sponsorship settings on one chain (`enabled`, caps, wallet management), versioned: send `If-Match: "<version>"`, a stale one gets `412 version-mismatch`. Its `allowlist` field is deprecated (`specs/INTEGRATION.md` §7.1) |
| `POST/GET /v1/admin/sponsorship/rules`, `GET/PATCH/DELETE /v1/admin/sponsorship/rules/:id`, `GET /v1/admin/sponsorship/rules/events` | tenant admin key | the contracts the tenant sponsors, one rule each: idempotent create by `clientReference`, optional `expiresAt`, at most `SPONSORSHIP_MAX_RULES_PER_CHAIN` (1000) active per chain, every change recorded |
| `POST /v1/platform/auth/challenge`, `/verify`, `/logout` | none / platform admin session; any `Origin` refused | platform admin sign-in with a wallet (EIP-4361): a server-issued message, exchanged once for a `gps_` session |
| `GET/POST /v1/platform/tenants`, `GET/PATCH/DELETE /v1/platform/tenants/:slug`, `…/suspend`, `…/resume`, `…/admin-keys`, `…/sessions/revoke`, `…/history` | platform admin session; any `Origin` refused | runtime tenant CRUD and lifecycle (active → suspended → deleted tombstone), generated admin keys, revoking one user's sessions (G5), history |
| `GET /v1/platform/chain-policies`, `PUT /v1/platform/chain-policies/:chainId`, `GET …/:chainId/history` | platform admin session; any `Origin` refused | each served chain's relay policy (stored, overrides, effective, problems); replace one chain's with `If-Match` on its version (`412 version-mismatch`, `428` without it); its change history |
| `POST /v1/platform/rpc/:chainId` | platform admin session; any `Origin` refused; its own rate limit | the console's chain read relay: the `/v1/rpc` read allowlist, `eth_getLogs` bounded to `PLATFORM_RPC_MAX_LOG_BLOCKS` |
| `GET/POST /v1/platform/admins`, `DELETE /v1/platform/admins/:id`, `GET /v1/platform/admins/history` | platform admin session; any `Origin` refused | the platform admins: list (with each one's `lastSignInAt` and `activeSessions`), add (can sign in at once), remove (revokes their sessions; `409 self-removal` / `409 last-admin`), and the append-only change history |
| `GET /v1/platform/admins/:id/sessions`, `DELETE /v1/platform/sessions/:sessionId` | platform admin session; any `Origin` refused | an admin's sessions from the last 30 days, newest first, with chain, and the user agent for the caller's own only, which are marked `current` (never a token or its hash, and no IP: behind the console's proxy it is the proxy's); ending one of **your own** sessions (`404` for another admin's: removing them ends all of theirs) |
| `GET /v1/platform/chains` | platform admin session; any `Origin` refused | each served chain's status, probed in parallel with a 3-second timeout each: the prober's verdict, last verification and last probe; the node's head and its age; whether the bundler answers and lists the configured EntryPoint, and its executor keys (address, balance, lane and how long it has been held, nonces) with the gas price, from giano-bundler's `giano_executors`; and, where it sponsors, the paymaster's ledger and the watcher's lag. The signer's health once. Never a node or bundler URL |
| `GET /v1/platform/drift` | platform admin session; any `Origin` refused | where the registry and ledger disagree with each sponsoring chain's paymaster: unknown tenants, enabled state against the registry status, ledger balance and withdrawal address (checked at the block the ledger describes, so a watcher behind is not drift), a registry tenant the chain funded with no ledger row, and tenants not compared. From the watcher's last pass while fresh, or computed on request; a chain that cannot be computed is an error for that chain. Also the metrics `giano_paymaster_drifted_tenants{chain}` and `giano_paymaster_unknown_tenants{chain}`; never a health failure |
| `GET /v1/platform/usage?chainId=&since=&until=` | platform admin session; any `Origin` refused | one chain's sponsorship decisions (allowed, refused, refusals by reason and by whose to fix: the tenant's `rules` (its own switch included) or `funds`, the `platform` (an outage), `other`) and settlements (settled, reverted, gas, fees and overhead in wei), in total and per tenant; settlements for a tenant this deployment does not know apart (`unknownTenant`), not in the total. The last 7 days unless given; at most 90 (`400 range-too-long`). From the recorded rows, never the chain; indexed by chain and time (migration 0010) |
| `GET /v1/platform/sponsorship-signer` | platform admin session; any `Origin` refused | the stored sponsorship signer (kind, KMS key ARN, address, version, who changed it and when; `version` 0 when none is stored), its health, its address's registration on each sponsoring chain, whether this wallet-api has a local key, and the previous signer with `removableAfter` ([Sponsorship signer](#sponsorship-signer)) |
| `POST /v1/platform/sponsorship-signer/check` | platform admin session; any `Origin` refused | a switch's checks on a key (`{ "kind": "hsm", "keyRef": "<key ARN>" }` or `{ "kind": "local" }`): its address, the signing probe and its registration on each chain. Stores nothing |
| `PUT /v1/platform/sponsorship-signer` | platform admin session; any `Origin` refused | switch the signer: `If-Match: "<version>"` (`428` without it, `412` for another), `400` for an alias ARN, an unknown field or `local` with no local key, `422` when the key fails the probe or is not a signer on a chain that answers, `409` in a TEE, where the environment chooses the signer, `503 environment-signer-unavailable` on the first switch when KMS does not give the environment key's address |
| `GET /v1/platform/sponsorship-signer/history?before=` | platform admin session; any `Origin` refused | every switch of the signer (`update`), newest first, 50 per page |
| `GET /healthz`, `GET /readyz` | public | liveness / readiness: the database, at least one ready chain, and the sponsorship signer; `/readyz?signer=skip` leaves out the signer |
| `GET /metrics` | bearer `METRICS_BEARER_TOKEN`; open only in a `development` deployment without the token | Prometheus metrics, `tenant`-labelled |

The wallet address bound to a credential is computed by calling the factory's on-chain
`getAddress(owners, nonce)` — the same source of truth the connector uses, so client- and
server-side derivation cannot drift.

## Configuration

All configuration is via environment variables, zod-validated at boot (see `src/config.ts` for
the authoritative schema and `deploy/docker-compose.reference.yml` for a fully commented
example). Highlights:

| Variable | Notes |
| --- | --- |
| `DATABASE_URL` | required |
| `GIANO_ENVIRONMENT` | required: `dev`, `stg`, `prd`, `reference`, `e2e`, `local-infra`, `local-dev`, `local-sepolia` or `test`. Selects the entry in `src/environments.ts`: the console host every platform admin sign-in message names (`siweDomain`/`siweUri`, changed only by a release, never stored; on `reference` set by `GIANO_CONSOLE_DOMAIN`), the init step's bootstrap platform admins, and whether this is a local stack. An environment with no console host registers no platform route |
| `GIANO_CONSOLE_DOMAIN`, `GIANO_BOOTSTRAP_ADMINS` | `reference` only (refused elsewhere): a self-hosted install's console host (lowercase hostname) and its bootstrap platform admins (comma-separated `0x` addresses, written into an empty table). Without `GIANO_CONSOLE_DOMAIN`, `reference` runs no console; the admins need it |
| `GIANO_KEY_CUSTODY` | `tee`, `reference` only: wallet-api runs in a measured TEE where the operator created the sponsorship key, so a production deployment accepts a `local` key. Unset elsewhere; setting it on an ordinary host protects nothing |
| `RUN_MIGRATIONS` | `true` = apply `migrations/*.sql` before listening. `false` in every compose file and on AWS, where the init step runs them (also: `node dist/migrate.js` one-shot) |
| `TENANT_FIXTURES` | **read only by the init step (`node dist/init.js`), only on a local-stack environment, never by the API**; init refuses to start if it is set anywhere else (which no longer reads the retired `TENANTS_SEED` either). JSON array of tenants, each created if its slug is missing and otherwise left untouched. Per tenant: `slug`, `id?` (pinned, for a tenant pre-registered on a devnet paymaster), `walletOrigin`, `rpId?` (defaults to and must equal the walletOrigin host — **irreversible per tenant**), `rpName`, `expectedOrigins?`, `allowedDappOrigins?`, `corsOrigins?`, `openRegistration?`, `adminKeys?` (plaintext in, stored sha256-hashed), `policy?` (partial `USEROP_*` overrides, bigints as decimal strings, plus `relayRateLimitPerMinute`), `branding?` |
| `GIANO_CHAINS` + `BUNDLER_BASE_URL` | the chains served: the backend chain document (`packages/contracts/chains.ts`) giano-bundler reads too; each chain submits to `<BUNDLER_BASE_URL>/<chainId>` unless its `walletApi.bundlerUrl` names another bundler |
| `BUNDLER_AUTH_TOKEN` | optional: the shared secret giano-bundler asks for when its own `BUNDLER_AUTH_TOKEN` is set (the same value, at least 32 characters, printable ASCII, no spaces). Sent as `Authorization: Bearer <token>` with every call to every chain's bundler: sends, estimates, receipt lookups and the chain-status probes. One token for all chains, so a chain whose `walletApi.bundlerUrl` names another bundler receives it too: leave it unset if that bundler is not yours. Never logged and never in an error a client sees: a bundler that refuses it surfaces as `Bundler HTTP 401`. Unset or empty: no `Authorization` header is sent |
| `CHAIN_ID` / `RPC_URL` / `BUNDLER_URL` | single-chain shorthand, mutually exclusive with `GIANO_CHAINS`; `BUNDLER_URL` is the exact endpoint. The shorthand has no `chainType`: wallet-api checks the GasPriceOracle code through `RPC_URL` to decide OP Stack. If giano-bundler sets `bundler.chainType` for this chain, use `GIANO_CHAINS` instead, so both services take the same type |
| `ENTRYPOINT_ADDRESS` / `FACTORY_ADDRESS` | default from the `@appliedblockchain/giano-contracts` registry for `CHAIN_ID` |
| `IMPLEMENTATION_ADDRESS` | the wallet implementation `FACTORY_ADDRESS` must clone; default from the registry only when the factory also comes from the registry. Without either, the comparison is skipped with a warning (`walletApi.implementation` in `GIANO_CHAINS`) |
| `USEROP_MAX_CALL_GAS`, `USEROP_MAX_VERIFICATION_GAS`, `USEROP_MAX_PRE_VERIFICATION_GAS`, `USEROP_MAX_PAYMASTER_VERIFICATION_GAS`, `USEROP_MAX_PAYMASTER_POST_OP_GAS`, `USEROP_MAX_FEE_PER_GAS`, `USEROP_MAX_PRIORITY_FEE_PER_GAS` | **overrides**, no default: set, each overrides that field of every chain's stored relay policy whose `GIANO_CHAINS` descriptor does not set it ([Relay policy](#relay-policy)); unset or empty, the stored policy applies. Prefer the console |
| `USEROP_ALLOWED_TARGETS`, `USEROP_ALLOWED_PAYMASTERS` | single-chain shorthand only, **overrides**: `any`, or comma-separated addresses. Unset, the stored policy applies |
| `USEROP_RATE_LIMIT_PER_MINUTE` | relay submissions per tenant per minute; a tenant's `policy` overrides it |
| `USEROP_RATE_LIMIT_PER_USER_PER_MINUTE` | relay submissions per user of a tenant per minute (20; `0` turns it off), counted before the tenant's window, so one user cannot spend it for the others. A refused submission takes no slot from the tenant's window. The stock wallet sends one submission per transaction or batch, and one per chain for an owner change |
| `SPONSORSHIP_RATE_LIMIT_PER_MINUTE` / `SPONSORSHIP_RATE_LIMIT_PER_USER_PER_MINUTE` | `POST /v1/paymaster` calls per tenant per minute (120), and per user of a tenant (40; `0` turns it off), counted before the tenant's window. The stock wallet makes 3 calls per transaction or batch |
| `CHALLENGE_TTL_SECONDS` / `SESSION_TTL_SECONDS` / `CEREMONY_RATE_LIMIT_PER_MINUTE` | tuning |
| `SPONSORSHIP_FEE_MARGIN_PERCENT` / `SPONSORSHIP_MIN_PRIORITY_FEE_CAP_WEI` / `SPONSORSHIP_PVG_MARGIN_PERCENT` | the live bounds on what `pm_getPaymasterData` signs ([Sponsorship fee bounds](#sponsorship-fee-bounds)): the margin over the chain's live fees in percent (500, at least 100), the priority fee that passes whatever the node suggests in wei (1000000), and the margin over the `preVerificationGas` an operation of its size needs on a chain that is not OP Stack (200; at least 110, or `0` to turn that bound off) |
| `SPONSORSHIP_SIGNER_KEY_REF` | the sponsorship signer while none is stored: a KMS key ARN (never an alias ARN), or a 32-byte hex private key (refused in the `production` class, except in a TEE). Optional outside a TEE: with no signer at all, wallet-api starts, refuses sponsorship and answers `503` on `/readyz`. Once a platform admin stores a signer, this variable chooses the key only in a TEE ([Sponsorship signer](#sponsorship-signer)) |
| `METRICS_BEARER_TOKEN` | bearer token for `GET /metrics`, at least 16 characters; required when `GIANO_DEPLOYMENT_CLASS` is `testnet` or `production` |
| `SESSION_IDLE_TIMEOUT_SECONDS` / `SESSION_MAX_PER_USER` | wallet session idle timeout (3600; at least 300, at most `SESSION_TTL_SECONDS`), live sessions per user before the ones used longest ago are revoked (10) |
| `TRUST_PROXY` | the proxies allowed to set `X-Forwarded-For`: comma-separated IPs, CIDRs and `loopback` / `linklocal` / `uniquelocal`. Unset trusts none, so behind a proxy `request.ip` is the proxy, the per-IP ceremony rate limit covers the whole tenant and the read relay has no per-client window. AWS sets the VPC CIDR. Never `true` |
| `PLATFORM_CHALLENGE_TTL_SECONDS` / `PLATFORM_SESSION_TTL_SECONDS` / `PLATFORM_RATE_LIMIT_PER_MINUTE` | sign-in nonce lifetime (300), absolute platform admin session lifetime (1800, at most 30 days), per-session and per-address limit (60) |
| `PLATFORM_RPC_RATE_LIMIT_PER_MINUTE` / `PLATFORM_RPC_MAX_LOG_BLOCKS` | the platform chain read relay (`/v1/platform/rpc/:chainId`): forwarded reads per session per minute (1200, a budget separate from the one above), and the widest `eth_getLogs` range it forwards (10000; at least 9000, the paymaster SDK's log window) |
| `RPC_RELAY_RATE_LIMIT_PER_MINUTE` / `RPC_RELAY_MAX_LOG_BLOCKS` | the tenant chain read relay (`/v1/rpc/:chainId`): forwarded reads per tenant per minute (3000), and the widest `eth_getLogs` range it forwards (10000) |
| `RPC_RELAY_RATE_LIMIT_PER_IP_PER_MINUTE` | the same relay, per tenant and client address per minute, counted before the tenant's window (an IPv6 client is counted by its /64). The relay needs no session and takes the tenant from the `Origin` header, so without it one client can spend a tenant's whole read budget. Unset: 600 when `TRUST_PROXY` is set, off when it is not, because `request.ip` behind a proxy is then the proxy for every user. Set it to turn the window on without `TRUST_PROXY` (wallet-api reached directly), or to `0` to turn it off. A refused read gets JSON-RPC `-32021` and takes no slot from the tenant's window. Rotating addresses still buys a new window each, so the tenant's window remains the ceiling |
| `USEROP_RECEIPT_RATE_LIMIT_PER_MINUTE` | the public receipt lookup (`GET /v1/userops/:hash/receipt`): requests per client IP per minute (1200). Not overridable per tenant, because the route has no tenant |
| `UPSTREAM_TIMEOUT_MS` / `UPSTREAM_MAX_RESPONSE_BYTES` | limits on every call to the bundler or a chain's node: the longest one call may take, headers and body together (10000), and the largest response body accepted (10485760, 10 MiB). A call past either limit gets a defined error: JSON-RPC `-32023` on the relays, and `504 upstream-timeout` or `502 upstream-response-too-large` on the REST routes |
| `UPSTREAM_SEND_TIMEOUT_MS` | the longest one `eth_sendUserOperation` to the bundler may take (300000). Longer than `UPSTREAM_TIMEOUT_MS` because giano-bundler holds a send until an executor lane is free, and above its stuck-lane bound (270 s with its defaults). A send past this limit is not recorded as failed: the bundler may still land it. The same applies to any other send error except the bundler's own JSON-RPC error (a dropped connection, a non-2xx HTTP status), because the bundler may have taken the operation before it. The row stays `accepted`, the caller gets JSON-RPC `-32023` or `504 send-outcome-unknown` with the `userOperationHash` to poll, and `GET /v1/userops/:hash` marks it `submitted` once the bundler finds it on chain. Sending the same operation again sends it to the bundler again (safe: the bundler returns the hash of an operation it already holds, and the EntryPoint nonce stops a second execution). The answer is `duplicate: true` only once the bundler accepts it; a refused resend leaves the row `accepted` |
| `TENANT_DELETE_MAX_LEDGER_LAG_BLOCKS` | delete refuses a ledger further than this behind the chain head (50); must exceed `PAYMASTER_WATCHER_CONFIRMATIONS` |

CORS is per-tenant (`corsOrigins`) and fail-closed; there is no global CORS allowlist.

## Development

```bash
pnpm dev            # tsx watch (needs DATABASE_URL etc. in env)
pnpm test           # vitest + testcontainers (needs Docker)
pnpm typecheck
pnpm openapi        # regenerate openapi/openapi.json (CI checks drift)
pnpm migrate        # apply migrations to DATABASE_URL
```

The integration tests exercise real WebAuthn ceremonies end-to-end using generated P-256 keys
and hand-encoded CBOR attestations — no browser needed.

## Platform admin sign-in from a script

For acceptance on a deployment, with a throwaway EOA a platform admin has added in the console's
Admins tab (remove it afterwards):

```sh
PLATFORM_ADMIN_PRIVATE_KEY=0x… pnpm -s --filter @appliedblockchain/giano-wallet-api platform:login --api https://api.dev.giano.appliedblockchain.dev
```

It prints only the session token on stdout. A real platform admin signs in through the console with
their own wallet.

## Docker

Build from the **repo root** (bundles the workspace `giano-contracts` dep, no registry auth):

```bash
docker build -f services/wallet-api/Dockerfile -t ghcr.io/appliedblockchain/giano-wallet-api .
```

- `deploy/docker-compose.reference.yml` — what client projects copy (postgres, the init step, wallet-api and wallet-web; a console only with `GIANO_CONSOLE_DOMAIN`).
- `deploy/docker-compose.dev.yml` — local stack incl. anvil + giano-bundler.
