# Giano — system architecture

This document is the **map**: the whole system on one page, at the altitude where the parts and the
boundaries between them are visible and nothing else is. It exists so that a reader who has to touch
one part can see what the others assume of it.

It is deliberately minimal. The **why** lives in
[`BUSINESS-REQUIREMENTS.md`](./BUSINESS-REQUIREMENTS.md); the **how**, in full, lives in the
work-stream specifications — [`MULTICHAIN_SPECS.md`](./MULTICHAIN_SPECS.md),
[`PAYMASTER-SPECS.md`](./PAYMASTER-SPECS.md), [`DEV-INFRASTRUCTURE.md`](./DEV-INFRASTRUCTURE.md) —
and the day-to-day in [`DEVELOPER-GUIDE.md`](./DEVELOPER-GUIDE.md). Where this document and one of
those disagree, the specification is right and this one is stale.

Status: **draft.** It describes the system as built, not as planned; [§8](#8-what-is-not-built-yet)
lists what is missing.

---

## Contents

1. [The shape of the system](#1-the-shape-of-the-system)
2. [The deployment](#2-the-deployment)
3. [The parts](#3-the-parts)
4. [What is decided from what](#4-what-is-decided-from-what)
5. [The path a transaction takes](#5-the-path-a-transaction-takes)
6. [Isolation](#6-isolation)
7. [Deployment profiles](#7-deployment-profiles)
8. [What is not built yet](#8-what-is-not-built-yet)

---

## 1. The shape of the system

Giano is a self-custodial smart-contract wallet that a user opens with a passkey, embedded in
someone else's application. Three properties determine every structural decision in it, and each one
costs something visible in the diagram below.

**The credential is isolated on its own origin.** Passkey ceremonies, signing and consent happen on a
*wallet origin* that is not the application's, and the application reaches it only through an
origin-pinned `postMessage` channel to a popup. This is what makes a compromised dApp unable to
obtain a signature the user did not approve — and it is why there are two browser contexts in every
integration rather than one library.

**Nothing on a server can sign.** The backend runs ceremonies, keeps records, decides policy and
relays; the authority to move assets exists only in the device credential. The one key the
deployment does hold — the sponsorship signer — can authorise *spending the operator's own gas
budget*, never a user's assets, and belongs in an HSM for exactly that reason.

**A deployment is configured, never forked.** Which chains are served, who the tenants are, what
each may sponsor: all of it is declarative configuration read at boot or rows written through an
admin key. A client who has to fork cannot take upgrades.

---

## 2. The deployment

Two tenants are drawn because there are two ways to be one: `stock` takes the Stock Wallet at its
own hostname, `byo` writes its own against the same packages and the same backend. The backend
cannot tell them apart, and that is the point.

```mermaid
flowchart TB

  subgraph TEN["TENANT-OWNED ORIGINS · the tenant owns the DNS, the certificate and the RP ID"]
    direction LR
    subgraph T1["TENANT 'stock' · the Stock Wallet at the tenant's own hostname"]
        direction TB
        T1_APP["dApp — app.a.example<br/><i>giano-connector</i> · declares the chain it wants"]
        T1_WEB["<b>giano-wallet-web</b> — our image<br/>wallet.a.example · RP ID = the host in the address bar<br/>rpId, dApp allowlist and brand name read from wallet-api's<br/>Host-resolved /v1/tenant-config, so one task serves<br/>every tenant that CNAMEs to it<br/>tenant owns the DNS and the certificate"]
        T1_APP -->|"popup postMessage · handshake carries chainId"| T1_WEB
    end

    subgraph T2["TENANT 'byo' · BRING YOUR OWN UI"]
        direction TB
        T2_APP["dApp — app.b.example<br/><i>giano-connector</i>"]
        T2_WEB["<b>Tenant-authored wallet SPA</b><br/>wallet.b.example · RP ID = wallet.b.example<br/>giano-wallet-kit<br/>reference implementation: e2e/wallet-byo<br/>its dApp allowlist ships with it, not with us"]
        T2_APP -->|"popup postMessage · handshake carries chainId"| T2_WEB
    end
  end

    subgraph OURS["APPLIED BLOCKCHAIN INFRASTRUCTURE · one deployment · every tenant · every served chain"]
        direction TB
        SEED[/"Tenant registry — rows written at runtime by Giano's platform admins<br/>in the console's Platform area (/v1/platform), never at boot<br/>slug · id, which IS the paymaster's bytes16 tenant key<br/>walletOrigin · rpId, immutable, the walletOrigin host · rpName<br/>expectedOrigins · allowedDappOrigins · corsOrigins<br/>openRegistration · adminKeys · policy overrides, per chain<br/>branding · memberInvites<br/>sponsorship rules are NOT here — each tenant writes its own"/]
        CHAINCFG[/"GIANO_CHAINS — the closed list of chains served<br/>one document for wallet-api, the bundler and the console<br/>chainId · rpcUrl · entryPoint · sponsorshipPaymaster<br/>per-service sections: factory · per-chain policy · bundler settings<br/>verified at boot; the API refuses to start on a structural failure"/]
        API["<b>giano-wallet-api</b><br/>holds no key that can move a user's assets<br/>tenant from Origin · Host · session · admin key<br/>chain named by the caller, admitted only by the registry<br/>WebAuthn ceremonies · sessions<br/>Relay + per-tenant audit<br/>ERC-7677 sponsorship: rules · ledger · watcher<br/>tenant-labelled metrics"]
        PG[("<b>Postgres 17</b><br/>every row tenant-scoped, and<br/>chain-scoped wherever<br/>it touches a chain")]
        SIGNER[/"Sponsorship signer<br/>authorises spending the operator's gas,<br/>never a user's assets<br/>HSM in production · a local key<br/>only for development and testnet"/]
        BUN["<b>giano-bundler</b><br/>one process, every served chain<br/>isolated per chain: lanes · estimator · lookup<br/>funded executor EOA, ours, funded on each chain<br/>never reached by a browser"]
        ADMIN["<b>giano-paymaster-admin</b><br/>Platform Admins' console · no backend, no database<br/>it reads the chain, and writes are signed<br/>by the operator's own wallet"]
        SEED -.-> API
        CHAINCFG -.-> API
        CHAINCFG -.-> BUN
        API <--> PG
        API -.->|"EIP-712 authorisation"| SIGNER
        API ==>|"Relay of the signed User Operation,<br/>to the bundler at POST /chainId"| BUN
    end

    subgraph CHAINS["SERVED CHAINS · the same deterministic addresses on every chain of a network class"]
        direction LR
        CA["<b>Chain A</b><br/>EntryPoint v0.9 · GianoSmartWalletFactory · GianoPaymaster proxy<br/>P-256 via the RIP-7212 precompile, else the in-contract FCL verifier"]
        CB["<b>Chain B … Chain N</b><br/>the same three contracts at the same addresses<br/>its own RPC, its own bundler lanes and executor funding, its own paymaster deposit"]
    end

    T1_WEB ==>|"/api · /.well-known/webauthn<br/>same-origin through nginx"| API
    T2_WEB ==>|"the same serving contract,<br/>reimplemented by the tenant"| API
    API -->|"nonce, deployment, paymaster state"| CA
    BUN ==>|"handleOps"| CA
    ADMIN ==> CA

    classDef client fill:#dcfce7,stroke:#16a34a,color:#14532d
    classDef ours fill:#fef3c7,stroke:#d97706,color:#713f12
    classDef chain fill:#ede9fe,stroke:#7c3aed,color:#3b0764
    class T1_APP,T1_WEB,T2_APP,T2_WEB client
    class API,PG,BUN,SEED,CHAINCFG,SIGNER,ADMIN ours
    class CA,CB chain
```

Three things in that picture are load-bearing and easy to lose.

**The RP ID is the tenant's hostname, never ours.** A passkey binds to the host in the address bar,
so the tenant's wallet hostname is the relying party even when the container answering it is one we
run and share. `rpId` is therefore immutable per tenant: changing it orphans every passkey created
against it, and nothing in the system can undo that.

**Tenant and chain are resolved per request, never per container.** One `wallet-api` process, one
`wallet-web` task, N relying parties and N chains. Nothing tenant-specific or chain-specific is held
in process state, which is why onboarding a tenant costs a DNS record, a certificate and a row —
and Chain Adoption costs a redeploy, but not a second deployment.

**The bundler is ours and is not a market.** No third party ever sees these operations; the
Relay in `wallet-api` is the only thing standing between a signed UserOperation and submission.
Removing the bundler in favour of direct `EntryPoint` submission has been analysed
([`BUNDLERLESS-SUBMISSION-REPORT.md`](../BUNDLERLESS-SUBMISSION-REPORT.md)) and not done.

---

## 3. The parts

**Published packages** — what an integrator installs.

| Package | Responsibility |
|---|---|
| `giano-connector` | The connector, the only package a dApp installs. An EIP-1193 provider plus wagmi and RainbowKit adapters; answers reads locally and sends everything requiring authority to the popup. Declares the chain and refuses a session granted on another. Contains no WebAuthn, credential or bundler code. |
| `giano-wallet-transport` | The postMessage protocol between the dApp and the Wallet Origin popup: a versioned, zod-validated JSON-RPC-over-`postMessage` envelope, origin-pinned on both ends, with chain negotiation in the handshake and a first-class refusal. |
| `giano-wallet-core` | The wallet-origin engine: the passkey smart account, per-chain provider, ERC-7677 paymaster client, and the injection seam through which it reaches `wallet-api`. |
| `giano-contracts` | Solidity sources, generated ABIs, the chain-descriptor type, and the per-chain address registry (`getGianoDeployment(chainId)`; CREATE3 addresses, one deterministic set per network class) — and the release fingerprints (`releaseOf`) that verify the code at any address. |
| `giano-paymaster-sdk` | Reads the paymaster's entire state and administers it on-chain; the caller supplies the signer, and every write is simulated first. Ships the `giano-paymaster` CLI. |

**Services** — what a deployment runs.

| Service | Responsibility |
|---|---|
| `giano-wallet-api` | The only stateful service. Its init step (`dist/init.js`) runs first: migrations, then the environment's bootstrap platform admins into an empty `platform_admins` table. WebAuthn ceremonies, sessions, the credential and wallet registry, the Relay and its audit log, the ERC-7677 sponsorship service with its rules engine, ledger, signer and chain watcher, and the per-tenant admin API. Serves `/.well-known/webauthn` for related-origin passkey sharing. |
| `giano-wallet-web` | The stock wallet origin: passkey ceremonies, the consent screens, the sponsorship refusal UI, and a same-origin nginx proxy to `/api`, `/rpc` and `/bundler`. Its RP ID comes from the browser's own hostname. |
| `giano-paymaster-admin` | The Platform Admins' console. Its paymaster view reads the paymaster contract and nothing else — no backend, no database, no cache that could be wrong about solvency. Its Platform area manages tenants and platform admins through `wallet-api`'s `/v1/platform` routes, over a same-origin proxy. |
| `giano-bundler` | In-house ERC-4337 submission service (`services/bundler`): one `handleOps` transaction per User Operation, no mempool. One instance serves every chain in the backend chain document, each at `POST /<chainId>` and isolated per chain inside the process (its own lanes, estimator and lookup); one executor account, funded on each chain. |
| `giano-devnet`, `giano-contracts-deployer` | An instant-boot anvil with the contracts pre-baked, and the deployer that puts them on a real chain. |

**On-chain** — the same three at the same addresses on every served chain.

`GianoSmartWallet` is an ERC-4337 account whose owners are P-256 passkey public keys or plain ECDSA
addresses, behind a UUPS proxy so it upgrades without changing address.
`GianoSmartWalletFactory` derives that address by CREATE2 from the owner set alone, so it is known
before the first transaction and identical on every chain. `GianoPaymaster` holds a per-tenant
balance and a treasury behind a UUPS proxy, verifies an EIP-712 authorisation from the sponsorship
signer, and debits gas plus fee plus overhead from the sponsoring tenant and nobody else.

---

## 4. What is decided from what

Every question the system has to answer on a request is answered from exactly one source, and the
sources do not overlap. This table is the shortest complete statement of the trust model.

| Question | Decided from | Enforced by |
|---|---|---|
| Which tenant? | `Origin` for ceremonies; `Host` for `/.well-known/webauthn`; the session for bearer routes; the admin key for admin routes — and only an **active** tenant answers any of them | Fail-closed: no tenant is `403`, an unknown host is `404`. A session whose tenant contradicts the `Origin` is rejected and counted. A suspended or deleted tenant is indistinguishable from an unknown one. |
| Is this caller a Giano platform admin? | The `platform_admins` table — seeded per environment into an empty table by the init step, then managed only by signed-in platform admins, with history and a guard against removing yourself or the last platform admin — and an EIP-4361 signature, for the environment's console domain, over a message the server issued, exchanged for a 30-minute platform admin session | `requirePlatformAdmin`, a lookup no tenant credential shares; platform routes refuse any request carrying an `Origin`, so no browser page can call them ([`PLATFORM-ADMIN-SPECS.md`](./PLATFORM-ADMIN-SPECS.md) §4). |
| Which chain? | The caller names it — request body, ERC-7677 params, or query — and may omit it only when exactly one chain is configured | The chain registry, built and structurally verified at boot. Unknown is `400`, unreachable is `503`. |
| Which wallet? | The passkey. Its public key is the owner; the address is CREATE2-derived from the owner set | The chain: the account verifies the signature against its own owner list. |
| May this operation be relayed? | The tenant's policy, merged from deployment defaults, chain descriptor, tenant base and tenant per-chain overrides | The Relay, before the bundler ever sees the operation; every decision is written to the audit log. |
| Should this be sponsored, and from whose money? | The tenant's sponsorship rules — deny by default, an explicit contract and function allowlist, a per-transaction cap — against `balance − reserved` | The rules engine off-chain, and the paymaster contract on-chain as a backstop that can only ever debit the tenant named in the authorisation. |
| Does the user agree? | The user, on the wallet origin, having been shown what the operation does, who asked and on which chain | The consent gate: no signature leaves without it, and a refusal is a typed outcome the dApp can handle, not a failure. |

The asymmetry is deliberate. A caller may *name* a tenant, a chain or a budget at any point; only
configuration ever *admits* one, and everything the chain will later verify is computed from the
admitted value rather than the named one.

---

## 5. The path a transaction takes

1. The dApp calls `eth_sendTransaction` on the connector's provider. The connector opens the popup
   and hands the request to the wallet origin over the pinned transport; the session already names
   the chain, granted at handshake.
2. The wallet origin's runtime for that chain asks the sponsorship service for stub paymaster data.
   The rules engine evaluates the candidate operation against the tenant's configuration and its
   available balance, and answers with a stub or a typed refusal. **A refusal is shown before the
   approve button exists** — the user is never asked to approve something that cannot be paid for.
3. The consent screen renders what the operation does, which application asked, and on which chain.
   The user approves.
4. The runtime builds the operation — nonce and gas estimates from that chain's bundler, factory
   data if the account is not yet deployed — and takes real paymaster data: the service re-evaluates
   authoritatively, reserves the maximum charge against the tenant's balance, and signs an EIP-712
   authorisation bound to the chain, the paymaster, the sender and the nonce.
5. The passkey signs the whole operation. This is the only signature that can move anything, and it
   is produced on the user's device, on the wallet origin, after consent.
6. `wallet-api` receives the signed operation, resolves the chain from the registry, hashes it
   against the *resolved* chain rather than the request body, applies the Relay Policy, records the
   decision, and relays to that chain's bundler.
7. The bundler submits `handleOps`. The EntryPoint validates the account's signature and the
   paymaster's authorisation, executes, and calls back into the paymaster, which debits gas plus fee
   plus overhead from the tenant and credits the fee to the treasury.
8. The watcher ingests the paymaster's events, settles the reservation against what was actually
   spent, reconciles the ledger against the on-chain deposit, and exports the solvency invariant as
   a metric. A breach is an insolvency, not a warning.

---

## 6. Isolation

Some of it the browser gives for free, and some of it the backend has to enforce. Both halves are
required; neither is sufficient.

**By the browser, structurally.** Distinct RP IDs mean a passkey created for one tenant cannot be
asserted for another — not "is refused", but cannot be offered. Cookies, `localStorage` and session
storage are per origin, so two tenants sharing one `wallet-web` container share nothing. The dApp
cannot script the wallet origin, and the transport pins both ends to expected origins.

**By the backend, deliberately.** Users, credentials, challenges, sessions, Related Origins, relay audit
rows, sponsorship rules, balances, reservations and settlements are all keyed on tenant, with the
uniqueness constraints scoped per tenant rather than globally. A session presented against another
tenant's origin, and a challenge redeemed under another tenant, are both rejected with a generic
error — no enumeration oracle — and counted on a per-tenant metric so the attempt is visible.
Sponsorship balances never pool: per tenant, and per chain within that tenant.

**User verification, at both verifiers.** Every passkey ceremony asks the authenticator to verify
the user (PIN, biometric or device passcode), and both parties that check a passkey signature
require the UV flag in the signed `authenticatorData`: the wallet-api at registration, sign-in and
owner addition, and the wallet contract on every UserOperation and ERC-1271 signature (BR-37). The
contract check is the one that protects assets, because anyone can submit a signed operation to the
EntryPoint without passing through the wallet-api. The backend check keeps credentials that cannot
verify the user out of Giano's flows, so a wallet never gains an owner that could not sign. What
neither can detect is an authenticator that sets UV without verifying anyone (some password-manager
extensions do). Evidence and threat model: [`docs/G4-WEBAUTHN-USER-VERIFICATION.md`](../docs/G4-WEBAUTHN-USER-VERIFICATION.md)
and the [G4 report](https://claude.ai/artifact/KDXpKqiifSnZTCpjA3ecEa).

**Wallet sessions, and what a stolen one is worth.** A passkey ceremony issues an opaque bearer
token. wallet-api stores only its hash, bound to the user, the credential and the wallet. A session
is not a signing key: every operation that moves funds still needs a fresh passkey signature. A
stolen token exposes the user's identity and credential list and can spend the tenant's relay and
sponsorship budgets, but cannot take assets. Its lifecycle bounds that exposure (G5,
[`openspec/changes/archive/2026-11-26-session-lifecycle`](../openspec/changes/archive/2026-11-26-session-lifecycle/design.md)):

- a session stops working after `SESSION_IDLE_TIMEOUT_SECONDS` unused (one hour by default) or
  `SESSION_TTL_SECONDS` after issue (24 hours), whichever comes first, and use never extends the
  second;
- a user holds at most `SESSION_MAX_PER_USER` live sessions (10). A new sign-in over the cap ends
  the ones used longest ago;
- a user can sign out of one device or every device (`/v1/sessions/logout-all`);
- the tenant's admin key, or a Giano platform admin, can end a user's sessions by user id or by
  wallet, and each revocation is recorded in the tenant history;
- the wallet treats wallet-api's 401 as the end of the session: it drops the token and asks for a
  passkey sign-in, and a dApp waiting on a request gets EIP-1193 4100, not 4001. The token goes
  only to wallet-api, so a bundler or sponsorship service configured elsewhere neither sees it nor
  can sign the user out with a 401 of its own.

The idle timeout limits a token nobody uses, not one in use: a stolen token presented at least
once an hour stays live until its absolute expiry (24 hours) or a revocation. Signing out
everywhere, or the tenant revoking the user's sessions, is what ends it sooner.

*Where the token lives (decided for 1.0).* The token stays a bearer token in the wallet origin's
`localStorage`, sent only as an `Authorization` header, so wallet-api's CORS allows no credentials.
An HttpOnly cookie would stop script on the wallet origin from *reading* the token, but an XSS
there could still make same-origin requests that carry the cookie while the page is open. Cookies
also work only same-origin, so every bring-your-own wallet and every cross-origin `walletApiUrl`
would need an `/api` proxy, and the published injection contract would change. The mitigation for
XSS is the wallet origin's Content Security Policy. The lifecycle above is what makes a stolen
token expire.

**What is not isolated, by design.** Every tenant sees every configured chain, and shares the
EntryPoint, the factory, the bundler and the paymaster contract. Session TTLs (absolute and idle),
the per-user session cap, challenge TTLs and the ceremony rate limit are deployment-wide. The relay rate limit is per tenant but shared across that
tenant's chains.

---

## 7. Deployment profiles

The same artifacts serve both, and single-chain single-tenant is the degenerate case of the general
shape rather than a separate build.

| | Hosted Deployment, the primary model | Self-Hosted Deployment |
|---|---|---|
| Who runs it | Applied Blockchain | The client, in their own estate |
| Tenants | Several unrelated ones, isolated per [§6](#6-isolation) | Usually one. Several of the client's own applications are possible, isolated per [§6](#6-isolation) |
| Chains | A `GIANO_CHAINS` list; the dApp names its chain at handshake | Typically one: `CHAIN_ID`, `RPC_URL`, `BUNDLER_URL` and nothing else. No chain picker, no `chainId` on any request |
| Contracts | Canonical | Canonical, or the client's own instances — a choice that is not reversible in practice, because the two are different wallet universes |
| Sponsorship signer | HSM in production | HSM in production. In a TEE (`GIANO_KEY_CUSTODY=tee`), a local key created inside the TEE, never an HSM key |
| Data | The operator's | Entirely in the client's infrastructure, in a jurisdiction of their choosing |

Chain Adoption is a deployment action, never an admin API call, and it is gated by the
[chain-adoption checklist](./CHAIN-ADOPTION.md) — the canonical EntryPoint, the factory
and implementation at the class's deterministic addresses running release code, a funded executor, a staked and funded paymaster. Steps skipped there fail
silently: contracts that work perfectly, at addresses the user's passkey does not control.

---

## 8. What is not built yet

Named here rather than left to be discovered. The requirement numbers are
[`BUSINESS-REQUIREMENTS.md`](./BUSINESS-REQUIREMENTS.md)'s.

- **Recovery (BR-33).** Credential management (BR-32) lets a user add a backup passkey — on the same
  device or another one — or an Ethereum account as a further owner, so a user who did so survives
  losing a device. Nothing prompts them to, though: a wallet is still created with one credential,
  and a user who loses every credential loses the wallet. This is the largest gap in the product,
  and the mechanism is still an open question.
- **Balances and history in the Wallet Origin app (BR-34).** The wallet appears to ask for approval and is
  not yet somewhere a user can go and look.
- **A tenant-onboarding interface (BR-35).** Tenants are provisioned only by Giano's platform admins,
  through `/v1/platform` and the console's Platform area
  ([`PLATFORM-ADMIN-SPECS.md`](./PLATFORM-ADMIN-SPECS.md)); there is no tenant-facing onboarding or
  self-service.
- **Multi-party approval (BR-36).** The account admits several owners; there is no threshold rule.
- **Branding (BR-18, partial).** A tenant's `branding` is accepted, validated and stored. The Stock
  Wallet shows only its `name` (else the tenant's RP name), and `logoUrl` is passed on but not
  shown.
- **Server-side dApp allowlist.** The stock `wallet-web` reads each tenant's dApp allowlist from
  wallet-api's `Host`-resolved `/v1/tenant-config`, and the browser enforces it. wallet-api does
  not check the calling dApp's origin on ceremony routes, so there is no server-side backstop. See
  [`INFRASTRUCTURE.md` §16.4](./INFRASTRUCTURE.md#164-a-host-resolved-tenant-config-endpoint).
- **Owner-set convergence across chains.** An owner change applies to the chain it was made on. The
  account already supports chain-independent replay of owner operations; the job that uses it, and
  the paymaster domain change it depends on, are not built.
