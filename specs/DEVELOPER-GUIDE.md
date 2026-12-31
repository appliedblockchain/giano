# Giano Developer Guide

**Everything you need to adopt Giano in a new project** — integrate a dApp, stand up the wallet
stack on any EVM chain, verify it on-chain, and run it in production. This is the entry point;
deeper reference material is linked at the end.

Giano is a self-hosted **passkey (WebAuthn / secp256r1) ERC-4337 smart-contract wallet**, forked
from the Coinbase Smart Wallet. The backend is **multi-tenant**: one wallet-api instance (one
Postgres, one bundler, one chain) serves one or many client projects. Every tenant owns its own
**wallet origin**, and that origin's host is the tenant's WebAuthn RP ID — the browser itself
refuses to surrender one tenant's passkeys to another's origin. A tenant's origin may serve
Giano's stock wallet-web UI **or a UI the tenant built itself** ("bring your own UI" — same
architecture, only the SPA's authorship differs; see
[§5.5b](#55b-byo-wallet-per-tenant)). Whether you run a single-tenant stack for
your own project or one instance for many clients, the deployment shape is identical — the
tenants are just rows, written by Giano's platform admins at runtime in paymaster-admin's Platform
area ([`PLATFORM-ADMIN-SPECS.md`](./PLATFORM-ADMIN-SPECS.md)). A dApp integrates only the thin
`@appliedblockchain/giano-connector` SDK plus its tenant's wallet URL; all wallet trust
(passkeys, signing, consent, bundler) lives on the wallet origin.

---

## Contents

- [1. How Giano fits together](#1-how-giano-fits-together)
- [2. Dependency inventory — software, keys/secrets, infrastructure](#2-dependency-inventory)
- [3. Part A — Run the whole thing locally in 5 minutes](#3-part-a--run-the-whole-thing-locally-in-5-minutes)
- [4. Part B — Integrate your dApp (the connector)](#4-part-b--integrate-your-dapp-the-connector)
- [5. Part C — Stand up the wallet stack on a new chain](#5-part-c--stand-up-the-wallet-stack-on-a-new-chain)
- [6. Part D — Verify & operate (`giano-doctor`)](#6-part-d--verify--operate-giano-doctor)
- [7. Part E — Production checklist](#7-part-e--production-checklist)
- [8. Troubleshooting](#8-troubleshooting)
- [9. Reference index](#9-reference-index)

---

## 1. How Giano fits together

An integration has **two halves**:

1. **Your dApp** (`app.yourapp.com`) — depends only on `@appliedblockchain/giano-connector` and a
   wallet URL. Its bundle contains **no** WebAuthn, credential, signing, or bundler code.
2. **The wallet origin** (`wallet.yourapp.com`) — the tenant-owned origin serving a Wallet Origin app
   (Giano's stock wallet-web, or one you built), fronting the shared backend: wallet-api
   (+ Postgres) and an ERC-4337 bundler, all pointed at an EVM chain where the Giano contracts
   are deployed.

```
  Browser
  ┌────────────────────┐        postMessage (JSON-RPC)       ┌──────────────────────────────┐
  │ dApp (app.yourapp) │  ── popup transport, origin-pinned ─▶│ wallet-web  (wallet.yourapp) │
  │  giano-connector   │                                     │  passkey ceremony + consent  │
  └────────────────────┘                                     └──────────────┬───────────────┘
        │ reads (eth_call…) answered dApp-side                   nginx same-origin proxy
        ▼                                                                    │  /api  (incl. /v1/rpc, /v1/bundler relays)
   EVM RPC (public)                                              ┌───────────┴───────────┐
                                                                 ▼                       ▼
                                                        wallet-api + Postgres     ERC-4337 bundler (giano-bundler)
                                                        WebAuthn, sessions,        signs+pays bundles
                                                        Relay + Relay Policy               │
                                                                 └──────────┬──────────────┘
                                                                            ▼
                                                              EVM chain: EntryPoint v0.9 →
                                                              GianoSmartWallet (passkey account)
```

**Trust boundary:** no private key or session secret ever reaches wallet-web or the dApp. The
browser only holds the passkey (non-extractable, in the platform authenticator) and an opaque
session token. Every server secret lives in wallet-api / bundler / deployer environments only.

**Tenancy:** tenant ≡ wallet origin ≡ RP ID, one to one. wallet-api resolves the tenant of every
ceremony request from its `Origin` header (authoritative — WebAuthn independently verifies the
ceremony ran on that origin), of `/.well-known/webauthn` from the `Host` header, of bearer routes
from the session, and of admin routes from the per-tenant admin key. All tenants share the chain,
EntryPoint, factory and bundler; users, credentials, challenges, sessions, policy and quotas are
isolated per tenant, and cross-tenant use is both structurally impossible at the credential layer
(distinct RP IDs) and rejected + alerted server-side.

**Key ideas** (full detail in the repo `README.md` and `GIANO-VS-COINBASE.md`):

- **Identity = passkey.** A WebAuthn secp256r1 credential created on the wallet origin; its 64-byte
  public key becomes an owner of a `MultiOwnable` smart account. Owners can be P-256 passkeys or
  plain ECDSA addresses.
- **Deterministic address.** `GianoSmartWalletFactory.getAddress(owners, nonce)` (CREATE2) gives the
  same wallet address before and after deployment, and — because the factory and implementation sit
  at deterministic CREATE3 addresses (a function of the network class's canonical deployer and fixed
  labels) — the same address on every chain of a class (all testnets, or all mainnets; the two
  classes have different deployers, so a passkey's testnet and mainnet addresses differ).
- **Transactions → User Operations.** The Wallet Origin repackages `eth_sendTransaction` into an ERC-4337 User Operation
  (EntryPoint v0.9). Gas is sponsorable by a paymaster.
- **Works on any EVM chain.** P-256 signatures verify via the **RIP-7212 precompile** where present
  (cheap), falling back to an **in-contract FreshCryptoLib verifier** where it isn't. (Don't assume
  which — [`giano-doctor`](#6-part-d--verify--operate-giano-doctor) probes it live.)

> **Legacy note.** Giano 0.x ran an *embedded* model where your dApp origin *was* the wallet. That
> surface has been removed — the connector ships only the provider described here. See
> `packages/connector/README.md` if you are migrating a 0.x integration.

---

## 2. Dependency inventory

Everything you must provide, made explicit. "Required" means the minimal working stack.

### 2.1 Software

| Dependency | Needed for | Notes |
| --- | --- | --- |
| **Node 24** | building/running any package or service, and the E2E demo/suite | the version in `.nvmrc`; CI and every image use the same major. Typechecking uses TypeScript 7 (`pnpm typecheck`); see the root README's *TypeScript toolchain* section. |
| **pnpm** (`corepack enable`) | the monorepo (workspaces, `-r` builds) | version pinned in root `package.json`. |
| **Docker** (+ Compose) | the local stacks, wallet-api tests, E2E | not required if you consume only published images + npm packages. Also what holds port 80 for the E2E demo's addresses, so that nothing has to run as root. |
| **Foundry** + git submodules (`pnpm git:init`) | compiling contracts / `forge test` / deploying to a new chain | **not** needed to consume the published `giano-contracts` package. |
| **viem** `^2.31` | the connector (required peer) | the connector's only hard peer dependency. |
| **wagmi** `^2.15`, **@rainbow-me/rainbowkit** `^2.2` | *optional* — only for `createGianoConnector` / `giano()` | omit if you use the raw EIP-1193 provider. |
| A **GitHub Packages** token | installing the `@appliedblockchain/*` npm packages | see below — they are published to GitHub Packages, not npmjs. |

**GitHub Packages auth** (the packages are `access: restricted` under `@appliedblockchain`):

```ini
# .npmrc (in your dApp repo)
@appliedblockchain:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${GITHUB_TOKEN}
```
> Routing the whole `@appliedblockchain` scope to GitHub Packages means you cannot also pull public
> `@appliedblockchain/*` packages from npmjs in the same project.

### 2.2 Keys & secrets

Store all of these in your platform's secret manager. Never commit them; never inline them in
compose files or `values.yaml`. The table below is the inventory; the metrics that tell you when
one of them is failing are in §6.

| Secret | Held by | Purpose | Funded? |
| --- | --- | --- | --- |
| `DEPLOYER_PRIVATE_KEY` | **the Applied Blockchain development team, from 1Password**, never a client deployment | the **canonical deployer** key of the chain's network class (`DEPLOYERS` in `packages/contracts/deploy/config.ts`): one for testnets, one for mainnets, the only keys that can put the contracts at their class's deterministic addresses. Development-team keys kept in 1Password, outside ABIP-8 scope (`docs/key-ceremony.md`); loaded into the deploying shell's environment only. The contracts-deployer Job runs without it and only verifies | **yes** — gas for the deploy; never mount into any pod or write to a file; losing one means no new chain of that class can get the deterministic addresses |
| `BUNDLER_EXECUTOR_PRIVATE_KEYS` | bundler | signs **and pays gas** for every `handleOps` transaction on-chain (reimbursed by the paymaster, but fronts the ETH); comma-separated, one lane each | **yes** — keep topped up (~0.05+), not refilled automatically; must differ from the deployer |
| `DATABASE_URL` | wallet-api, its init step | Postgres DSN (credentials, sessions, audit) | n/a |
| tenant admin keys (issued in the console's Platform area) | the tenant's backend | per-tenant server-to-server ceremony options + ROR admin (required unless the tenant sets `openRegistration: true`); generated by wallet-api, shown once, stored sha256-hashed | n/a |
| `POSTGRES_PASSWORD` | Postgres (reference/prod stacks) | DB credentials | n/a |
| session bearer tokens | issued to browsers | authenticate `/v1/*` | short TTL, revocable, only the sha256 hash is stored |

> **Repo-history rotation task:** earlier `.env-*` files under `services/custom-example` contained
> **Coinbase CDP bundler API keys committed to git history** — the files are gone but the keys
> remain in history, so treat them as public and rotate them. Real deployments supply bundler URLs
> via untracked env only.

wallet-api itself **holds no private key** — it never signs; it relays *signed* UserOps to the
bundler and reads the chain read-only. The EntryPoint address is server-configured, never taken from
a request.

### 2.3 Infrastructure services

| Service | Image / tech | Port | Required? |
| --- | --- | --- | --- |
| **Postgres 17** | `postgres:17-alpine` or managed | 5432 | **yes** — wallet-api state (users, credentials, sessions, challenges, User Operation log, Related Origins) |
| **wallet-api** | `ghcr.io/appliedblockchain/giano-wallet-api` (Fastify) | 8080 | **yes** — multi-tenant: WebAuthn ceremonies, sessions, the Relay for every tenant |
| **wallet-web** | `ghcr.io/appliedblockchain/giano-wallet-web` (nginx + React) | 8080 | the passkey popup origin. Every tenant needs its own TLS host (= that tenant's irreversible RP ID), but **not** its own container: one per tenant, or one shared instance every tenant `CNAME`s to — see [§5.5a](#55a-two-topologies-per-tenant-container-or-shared-ui). Tenants bringing their own UI deploy their own SPA instead (reference: `e2e/wallet-byo/`) |
| **ERC-4337 bundler** | `ghcr.io/appliedblockchain/giano-bundler` (in-house, `services/bundler`) | 4337 | **yes** — needs a funded executor EOA; any ERC-4337 bundler works |
| **EVM RPC** | public or your own node | — | **yes** — must support `eth_call` state overrides (the bundler never calls `debug_traceCall`), unless the chain sets `bundler.stateOverride: false` |
| **Deployed contracts** | factory + implementation (+ paymaster/test-ERC20 for demos) | — | **yes** — deployed per chain by the class's canonical deployer; no public chain carries a deployment of the current release yet |

---

## 3. Part A — Run the whole thing locally in 5 minutes

The E2E compose stack boots the **entire system** with contracts pre-baked into an instant-boot
anvil devnet — nothing to deploy by hand. Its `init` one-shot (`node dist/init.js`) creates **two tenants** against the one shared
backend, so it doubles as a working multi-tenancy demo: tenant `stock` serves the Stock
Wallet, wallet-web, and tenant `byo` serves a BYO Wallet, wallet-byo.

```sh
pnpm install
# once per machine: the images build on Docker Hardened Images, and dhi.io needs a Docker Hub login
# (an account made with Google/GitHub sign-in uses a personal access token as the password)
docker login dhi.io
# --profile portless adds the container that lends the stack port 80
docker compose --profile portless -f deploy/docker-compose.e2e.yml up --build

# register the names, then wait until they answer
pnpm -F @appliedblockchain/giano-e2e portless:up
```

Nothing here is addressed by port. [portless](https://github.com/vercel-labs/portless) maps each
name below to the loopback port behind it. The table of names lives in `e2e/origins.mjs`, and
everything else — the fixtures, the `TENANT_FIXTURES` in `deploy/docker-compose.e2e.yml`, the
Playwright suite — reads its origins from there, so there is one place to change and nowhere for
a stale port to hide. `portless:up` registers the routes, starts the proxy if it is not already
running, and refuses to return until the names answer; `portless:down` removes them again.
`pnpm test` does the same thing itself (Playwright `globalSetup`), so the suite needs no
separate step.

And none of it runs as root. A URL with no port *is* port 80, which macOS and Linux reserve for
root, so the usual price of a port-free URL is `sudo portless proxy start`. Docker can pay it
instead: it already binds this stack's host ports through its own privileged helper, so the
`portless-port80` service holds port 80 and relays it — bytes and Host header untouched, which
is what keeps tenant-by-Host resolution working — to portless listening unprivileged on 1355.
`/etc/hosts` is left alone too, since portless only writes it when it can. The sudo route still
works if you prefer it (`sudo pnpm -F @appliedblockchain/giano-e2e portless:proxy`, then drop
`--profile portless`); that is what CI does, where sudo is free and one less container is worth
more than symmetry.

[`e2e/README.md`](../e2e/README.md) is the full reference for all of this — the four origins, the
relay-to-proxy chain, the `portless:*` scripts, how to add or rename a name (and why renaming a
*wallet* name changes an RP ID), and what to do when an address misbehaves.

| Service | URL | Notes |
| --- | --- | --- |
| devnet (anvil) | http://rpc.localhost | chain 31337, contracts pre-deployed |
| bundler (giano-bundler) | http://bundler.localhost | EntryPoint v0.9 |
| wallet-web (tenant `stock`) | http://wallet.localhost | the Stock Wallet (open directly for the Settings view) |
| wallet-api | http://api.localhost | shared multi-tenant backend (also reached via each wallet origin's `/api` proxy) |

`*.localhost` resolves to `127.0.0.1` automatically. Run the sample thin-SDK dApp against
tenant `stock`:

```sh
pnpm --filter @appliedblockchain/giano-e2e dapp        # http://app.localhost
```

Open **http://app.localhost**, create a passkey wallet, connect, and send a sponsored
transaction.

To exercise the second tenant — the **BYO Wallet** (`e2e/wallet-byo/`, a framework-free SPA
built on `giano-wallet-kit`, and the reference implementation
for tenants bringing their own UI):

```sh
pnpm --filter @appliedblockchain/giano-e2e wallet-byo                             # http://wallet-byo.localhost
DAPP_PORT=4401 WALLET_URL=http://wallet-byo.localhost \
  pnpm --filter @appliedblockchain/giano-e2e dapp                                 # http://app-byo.localhost
```

`DAPP_PORT` picks which loopback port the fixture listens on, and therefore which name serves
it: 4401 is the target of `app-byo.localhost` (see `e2e/origins.mjs`).

Open **http://app-byo.localhost** and repeat the flow — same backend, different wallet
origin, different UI, cryptographically separate passkeys.

The **reference dApp** (`services/custom-example`, the code this Part B describes) runs on its own
names so it never collides with the fixture: `pnpm demo:stock` → **http://demo.localhost** (tenant
`stock`) and `pnpm demo:byo` → **http://demo-byo.localhost** (tenant `byo`). It reaches every SDK
method, provokes every failure path from a *Failure lab* card, and records every outcome in a
persistent ledger you can export as JSON — see its [README](../services/custom-example/README.md).
Tear down with
`docker compose --profile portless -f deploy/docker-compose.e2e.yml down` and
`pnpm -F @appliedblockchain/giano-e2e portless:down`.

Confirm the deployment on-chain any time:

```sh
pnpm run doctor chain --rpc http://rpc.localhost --chain-id 31337 \
  --factory 0x9c01925D07527A7920031196396A9c37421715A2 \
  --paymaster 0xE1deC1e97c1e4F4de427AFB0a5Fdbf26D3b1CcF1
```

---

## 4. Part B — Integrate your dApp (the connector)

### 4.1 Install

```sh
npm install @appliedblockchain/giano-connector viem
# optional, for wagmi / RainbowKit:
npm install wagmi @rainbow-me/rainbowkit
```
(plus the `.npmrc` from [§2.1](#21-software)).

### 4.2 Create the provider

`createGianoWalletProvider` returns an EIP-1193 provider pointed at your wallet origin. **One
provider per chain**: a provider is bound to one chain for its life, so addressing another chain
means constructing another provider over the same wallet origin — never a switch. The reference
dApp keeps them in a registry (`services/custom-example/src/lib/chains.ts`):

```ts
import { createGianoWalletProvider } from '@appliedblockchain/giano-connector';
import { createPublicClient, defineChain, http } from 'viem';

const chain = defineChain({ id: 84532, name: 'Base Sepolia', nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 }, rpcUrls: { default: { http: ['https://…'] } } });

const provider = createGianoWalletProvider({
  walletUrl: 'https://wallet.yourapp.com', // your deployed wallet origin (its origin is what matters)
  chain,
  transport: http(chain.rpcUrls.default.http[0]), // the read path: answered dApp-side, no popup
  walletApiPath: '/api', // where the wallet origin proxies wallet-api (nginx default)
});
// Reads that need no wallet — balances, code, token metadata — go through a plain viem client:
const publicClient = createPublicClient({ chain, transport: http(chain.rpcUrls.default.http[0]) });
```

| Option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `walletUrl` | `string` | — (required) | URL of your wallet-web deployment; only its origin is used |
| `chain` | viem `Chain` | — (required) | target chain |
| `transport` | viem `Transport` | `http(chain.rpcUrls.default.http[0])` | read-path transport; reads are answered dApp-side, no popup |
| `walletApiPath` | `string` | `'/api'` | path under the wallet origin that proxies to wallet-api (nginx default) |
| `storage` | `Pick<Storage,…>` | `localStorage` | session-resume persistence |
| `sdkVersion` | `string` | `'1.0.0'` | sent in the transport handshake |
| `passkeyUserName` | `string \| (() => string \| undefined)` | none | who the user is, such as their email: a passkey the connect creates is named `<brand> · <name>` |
| `loginHint` | `string \| (() => string \| undefined)` | none | the wallet address you expect for your user: the wallet tells the user when they are on another account |
| `prompt` | `'select_account' \| 'create'`, or a function | none | what the connect screen leads with: a choice of accounts, or a new account |

**`passkeyUserName`.** Pass a function when you create the provider before you know the user: it is
read at each connect, and must be synchronous.

```ts
let currentUser: { email: string } | undefined; // your application's own session

const namedProvider = createGianoWalletProvider({
  walletUrl: 'https://wallet.yourapp.com',
  chain,
  passkeyUserName: () => currentUser?.email,
});
```

A name is 1 to 120 characters after trimming, without control, formatting or line separator
characters. An invalid name is left out with a console warning and the connect continues; the passkey
is then named after the brand alone. The connect screen shows the user the full name first. An email
you give becomes visible in the user's password manager, which may sync or share it.
[`INTEGRATION.md`](./INTEGRATION.md) §9 has the full rules.

**`loginHint` and `prompt`** guide the user to the right account and decide nothing: always check the
returned address. [`INTEGRATION.md`](./INTEGRATION.md) §9, "Reaching the right account", has the
details.

**What runs where:** reads (`eth_call`, `eth_chainId`, …) are answered locally; `eth_accounts`
answers from the cached session (no popup); wallet methods (`eth_requestAccounts`,
`eth_sendTransaction`, `personal_sign`, `eth_sign`, `eth_signTypedData_v4`, the User Operation methods, `signed_eth_call`, and Giano's own
`giano_openWalletManagement`, `giano_reviewPendingMembers` and `giano_inviteMember`) open the popup where the user approves with a passkey. `waitForUserOperationReceipt` polls the
wallet-api's public receipt endpoint — **your dApp never needs a bundler URL.**

### 4.3 Wire it to wagmi or RainbowKit

```ts
// wagmi
import { createGianoConnector } from '@appliedblockchain/giano-connector';
import { createConfig, custom } from 'wagmi';
import { baseSepolia } from 'wagmi/chains';

const config = createConfig({
  chains: [baseSepolia],
  transports: { [baseSepolia.id]: custom(provider) },
  connectors: [createGianoConnector({ provider })],
});

// or RainbowKit
import { giano } from '@appliedblockchain/giano-connector';
const wallet = giano({ provider }); // use inside connectorsForWallets(...)
```

The wagmi connector adds `waitForUserOperationReceipt(hash)` returning a viem
`UserOperationReceipt` — the ERC-4337 hook to await inclusion after `eth_sendTransaction`.

### 4.4 The core flows (raw provider)

```ts
// connect (MUST be from a user gesture — opens a popup)
const accounts = await provider.request<string[]>({ method: 'eth_requestAccounts' });

// send a sponsored transaction → returns a User Operation hash, then await the receipt
const [account] = await provider.request<string[]>({ method: 'eth_accounts' });
const hash = await provider.request<string>({
  method: 'eth_sendTransaction',
  params: [{ to: account, value: '0x0' }],
});
const receipt = await provider.request<{ success: boolean }>({
  method: 'waitForUserOperationReceipt',
  params: [hash],
});

// sign
const sig = await provider.request<string>({ method: 'personal_sign', params: [hexMessage, account] });
const typed = await provider.request<string>({ method: 'eth_signTypedData_v4', params: [account, JSON.stringify(typedData)] });

// events + teardown
provider.on('accountsChanged', (accts) => { /* … */ });
provider.on('disconnect', () => { /* … */ });
provider.disconnect(); // this application only: the user stays signed in to Giano
await provider.signOut(); // also ends the Giano session on this browser: use it on your own sign-out
```

`signOut()` opens no popup and resolves with `{ ended }`.
[`INTEGRATION.md`](./INTEGRATION.md) §9, "Signing the user out", has the details.

The connect flow as the reference dApp runs it (`services/custom-example/src/state/store.tsx`): after
`eth_requestAccounts`, read back `eth_chainId` and compare it with the chain you constructed the
provider for, and read `provider.supportedChainIds` to learn which chains the wallet serves:

```ts
const accounts = await provider.request<string[]>({ method: 'eth_requestAccounts' });
const granted = await provider.request<string>({ method: 'eth_chainId' });
if (Number.parseInt(granted, 16) !== provider.chainId) throw new Error('granted chain differs from the configured chain');
const served = provider.supportedChainIds; // e.g. [84532, 11155111]
```

(A complete, framework-free reference is `e2e/dapp/main.ts`; the full reference integration is
`services/custom-example`.)

#### Sign-in messages

When your dApp asks `personal_sign` (or `eth_sign`) for a Sign-In with Ethereum (EIP-4361) message, the Stock Wallet
shows its statement as the main text, and the full message under "Show details". For example, for
`https://app.example.com` on chain 84532:

<!-- sign-in-message-example -->
```text
app.example.com wants you to sign in with your Ethereum account:
0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045

Sign in to Example to continue

URI: https://app.example.com/login
Version: 1
Chain ID: 84532
Nonce: 32891756abcdef
Issued At: 2026-12-01T10:00:00.000Z
```

The user sees the statement only when all of these are true:

- **The format is exact.** The fields are those of EIP-4361, in its order, with LF line endings and nothing before or
  after. The statement is one line. It may have accents, but its only blank character is the ASCII space.
- **The domain is your dApp's origin**: the same host and port. A subdomain or a parent domain does not match. When the
  message names a scheme, it is the origin's.
- **The address is the connected account**, and **the chain id is the session's chain**.
- **The `URI` is on your dApp's host.** Its scheme, port and path may differ.
- **No resource grants capabilities** (`urn:recap:`).

With no statement, the main text is "Sign in to `<domain>`". A message for another domain, address or chain shows a
warning for each difference and the full message, and the user can still sign it. Any other message is shown in full.

This changes only what the user sees. Your server still verifies the nonce, the times and the signature.

### 4.5 Error handling & popup requirements

```ts
import { HandshakeRefusedError, RPC_ERRORS, TransportError, TransportRpcError, UnsupportedChainError } from '@appliedblockchain/giano-connector';

try {
  await provider.request({ method: 'eth_requestAccounts' });
} catch (err) {
  if (err instanceof UnsupportedChainError) {/* 4902: the wallet does not serve this chain — err.requestedChainId, err.supportedChainIds */}
  else if (err instanceof HandshakeRefusedError && err.reason === 'origin-not-allowed') {/* this dApp origin is not in the tenant's allowedDappOrigins */}
  else if (err instanceof TransportRpcError && err.code === RPC_ERRORS.USER_REJECTED) {/* 4001: rejected — or refused in the wallet before approval (sponsorship); the dApp cannot tell which */}
  else if (err instanceof TransportRpcError && err.code === RPC_ERRORS.DISCONNECTED) {/* 4900: the wallet ended the session — reconnect */}
  else if (err instanceof TransportError && err.code === 'POPUP_BLOCKED') {/* not a user gesture, or COOP same-origin */}
  else if (err instanceof TransportError && err.code === 'REQUEST_TIMEOUT') {/* e.g. no receipt within 120 s — poll again by hash */}
}
```

The reference dApp turns each of these into a ledger entry with the class, code, message and data
(`services/custom-example/src/lib/errors.ts`), and its *Failure lab* card provokes every one of them
on purpose.

- **Call wallet methods from a user gesture** (a click handler). Safari blocks popups otherwise.
- **Do not send `Cross-Origin-Opener-Policy: same-origin` from the dApp** — it severs
  `window.opener` and the handshake times out. Use `same-origin-allow-popups` or no COOP header.
- User rejection → `TransportRpcError` code `4001`; blocked popup → `TransportError` `POPUP_BLOCKED`;
  lost session → `disconnect` event (reconnect via `eth_requestAccounts`).
- **Check your setup before the first popup.** Three deployment mistakes surface only as timeouts
  otherwise: your dApp origin missing from the tenant's `corsOrigins` (receipts unreadable), a COOP
  `same-origin` header on your page, and an RPC that serves a different network than the chain you
  configured. The reference dApp's *Preflight* card (`services/custom-example/src/lib/preflight.ts`)
  fetches `${walletUrl}/api/v1/version` (reachability, CORS and the wallet-api version), re-fetches its
  own page to read the COOP header, and compares each RPC's `eth_chainId` with its configuration.

---

## 5. Part C — Stand up the wallet stack on a new chain

The worked example below is Ethereum Sepolia. Public chain settings persist in `deploy/chains/*.json`;
select a profile with `--chain` or provide another JSON profile with `--config`. The full runbook is
[`deploy/contracts/DEMO.md`](../deploy/contracts/DEMO.md).

### 5.1 Contracts

- **On a registry chain:** nothing to do — the addresses ship in `@appliedblockchain/giano-contracts`
  (`getGianoDeployment(chainId)`). None is registered yet: the testnet and mainnet canonical
  deployers are not configured (`DEPLOYERS` in `packages/contracts/deploy/config.ts` are `null`).
- **On any other chain:** deploy once, with the Canonical Deployer of the chain's Network Class (the
  profile's `network`). Both keys are development-team keys kept in 1Password, outside ABIP-8 scope,
  and are never handed to clients (`docs/key-ceremony.md`). The scripted testnet flow:
  ```sh
  cp deploy/contracts/operator.env.example deploy/contracts/ethereum-sepolia.local.env
  # Configure operator inputs; public chain settings persist in deploy/chains/ethereum-sepolia.json.
  pnpm contracts:funding --chain ethereum-sepolia --env-file deploy/contracts/ethereum-sepolia.local.env
  pnpm contracts:deploy --chain ethereum-sepolia --env-file deploy/contracts/ethereum-sepolia.local.env
  ```
  It uses `CANONICAL_DEPLOYER_PRIVATE_KEY` for the deploy and `DEPLOYER_PRIVATE_KEY` as the demo's
  operator (the paymaster's `ROLE_ADMIN`). Load the testnet Canonical Deployer's key from its
  1Password item into the deploying shell's environment only, never into the `.local.env` file or
  any other file in the repository; a testnet run never takes the mainnet key. On a mainnet profile
  the wizard warns on any deviation (an override, another signing key) and requires typing
  `deviate <profile>`. Anyone can verify a chain without a key:
  `pnpm --filter @appliedblockchain/giano-contracts deploy:cli core --rpc <url> --role-admin <0x…>`
  with no `DEPLOYER_PRIVATE_KEY` checks every contract and its code, and sends nothing. In
  containers/CI, use the `giano-contracts-deployer` image (the Helm pre-install hook) with `RPC_URL`,
  `CHAIN_ID` and `ROLE_ADMIN`, and no key. On devnet, pass `--impersonate`
  (`DEPLOYER_IMPERSONATE=true` for the image).
- **CREATE3 determinism:** every contract is deployed through CreateX with a permissioned salt, so
  its address is a pure function of the class's canonical deployer and a fixed label — identical on
  every chain of the class, whatever the release or compiler. Only that deployer can deploy there;
  CreateX must be present at `0xba5Ed…ba5Ed`. A profile may override single addresses (`addresses`);
  overrides are verified and recorded as deviations, never deployed. Code is verified by release
  fingerprint (`releaseOf`) wherever it sits. The deploy CLI records each chain in
  `packages/contracts/deployments/<chainId>.json`; commit it and run `pnpm gen:addresses`.
- **P-256 bootstrap:** if the chain lacks the RIP-7212 precompile *and* the FreshCryptoLib verifier,
  passkey validation will fail. Deploy the verifier with `pnpm --filter
  @appliedblockchain/giano-contracts deploy:cli p256 --rpc <url>` (it also installs the Arachnid
  CREATE2 proxy if absent). Verify with `giano-doctor` (§6) — it probes support live rather than
  assuming.

### 5.2 Bundler

Run `giano-bundler` with a funded executor. It sends every User Operation as its own `handleOps`
transaction, signed and paid for by the executor (reimbursed by the paymaster deposit, but must
front the ETH). Env ([`services/bundler/README.md`](../services/bundler/README.md)):

- `GIANO_CHAINS` (required) — the backend chain document wallet-api reads too
  (`packages/contracts/chains.ts`): per chain `chainId`, `name`, `rpcUrl`, optional `entryPoint`
  (default canonical v0.9), and an optional `bundler` section (`enabled`, `rpcUrl`, `chainType`,
  `maxBlockRange`). One process serves every chain in it, at `POST /<chainId>`, each isolated in its
  own lanes, estimator and lookup; point wallet-api's `BUNDLER_BASE_URL` at it.
- `BUNDLER_EXECUTOR_PRIVATE_KEYS` (required, **funded on every chain served**, comma-separated — one
  lane each per chain; nonces are per chain, so one key serves all). Kept out of the document, which
  reaches wallet-api.
- `BUNDLER_AUTH_TOKEN` (optional) — a shared secret with wallet-api, which sets the same variable.
  When set, every JSON-RPC request must carry it as a bearer token; `GET /health` and
  `GET /metrics` stay open. The bundler does not trace validation, so keep its port reachable from
  wallet-api alone whether or not the token is set (`services/bundler/README.md`, "Access
  control"). It also refuses an operation whose `factory` is not the chain's own
  (`walletApi.factory`, else the registry's).
- The single-chain `BUNDLER_RPC_URL`, `BUNDLER_ENTRYPOINT`, `BUNDLER_CHAIN_TYPE`,
  `BUNDLER_MAX_BLOCK_RANGE` and every `ALTO_*` variable are **refused at boot**.
- UserOps are validated by `eth_call` simulation with a state override, so the RPC needs
  `eth_call` state overrides but never `debug_traceCall`. There is no ERC-7562 tracing: nothing in
  Giano's own stack checks that account and paymaster validation stays ERC-7562-compliant.
- The image refuses to start with the well-known anvil key unless `GIANO_DEV_MODE=true`.

### 5.3 Postgres + migrations

External Postgres by default. Run the init step, `node dist/init.js` (needs `DATABASE_URL` and
`GIANO_ENVIRONMENT`), to completion before wallet-api starts, and run wallet-api with
`RUN_MIGRATIONS=false`: it applies migrations, then writes the environment's bootstrap platform admins into
an empty `platform_admins` table, then, on local compose stacks only, the `TENANT_FIXTURES` tenants. Every
compose file runs it as an `init` service, and AWS as an init container. `RUN_MIGRATIONS=true` on
wallet-api, or the one-shot `node dist/migrate.js` (the Helm chart runs it as a pre-install/upgrade
Job), still apply migrations alone. Migrations are backward-compatible across one minor version.

### 5.4 wallet-api environment

Full schema in `services/wallet-api/src/config.ts`. Required and notable vars:

| Var | Required | Notes |
| --- | --- | --- |
| `DATABASE_URL` | ✓ | Postgres DSN (secret) |
| `CHAIN_ID`, `RPC_URL`, `BUNDLER_URL` | ✓ | chain wiring (one chain for all tenants) |
| `GIANO_CHAINS`, `BUNDLER_BASE_URL` | instead of the three above | several chains: the backend chain document the bundler reads too (shared fields, then a `walletApi` section with `factory`, `policy`, `bundlerUrl`); each chain submits to `<BUNDLER_BASE_URL>/<chainId>` unless `walletApi.bundlerUrl` is set. Mutually exclusive with the shorthand |
| `ENTRYPOINT_ADDRESS`, `FACTORY_ADDRESS` | conditional | default from the registry; **required when `CHAIN_ID` is not in the registry** |
| `IMPLEMENTATION_ADDRESS` | optional | the wallet implementation the factory must clone; default from the registry. Unset outside the registry: the comparison is skipped with a warning |
| `USEROP_MAX_*`, `USEROP_ALLOWED_TARGETS`, `USEROP_ALLOWED_PAYMASTERS` | — | relay policy **overrides**: each chain's policy lives in the database and is edited in the console (*Relay policy*); a variable set here overrides that field (gas as integers, fees in wei). Each tenant's `policy` jsonb applies on top |
| `USEROP_RATE_LIMIT_PER_MINUTE` | — | relay submissions per tenant per minute; a tenant's `policy` overrides it |
| `USEROP_RATE_LIMIT_PER_USER_PER_MINUTE` | — | relay submissions per user of a tenant per minute (default `20`, `0` turns it off), counted before the tenant's window so one user cannot spend it for the others |
| `CHALLENGE_TTL_SECONDS`, `SESSION_TTL_SECONDS`, `CEREMONY_RATE_LIMIT_PER_MINUTE` | — | TTLs / rate limit |
| `METRICS_BEARER_TOKEN` | conditional | bearer token for `GET /metrics`, at least 16 characters; **required when `GIANO_DEPLOYMENT_CLASS` is `testnet` or `production`** |
| `SESSION_IDLE_TIMEOUT_SECONDS`, `SESSION_MAX_PER_USER` | — | wallet session idle timeout (default 3600, 300 to `SESSION_TTL_SECONDS`) and live sessions per user (default 10) |
| `TRUST_PROXY` | behind a proxy | the proxies allowed to set `X-Forwarded-For` (IPs, CIDRs, `loopback`, `linklocal`, `uniquelocal`). Without it, `request.ip` is the proxy's address, the ceremony rate limit, keyed per tenant and IP, applies to the whole tenant, and the read relay has no per-client window. The new device's claim poll has its own bucket with the same ceiling, so it cannot 429 the approving device's ceremonies. Name the proxies' networks rather than a hop count; never `true` |
| `RPC_RELAY_RATE_LIMIT_PER_MINUTE`, `RPC_RELAY_RATE_LIMIT_PER_IP_PER_MINUTE` | — | the tenant chain read relay (`/v1/rpc/:chainId`): forwarded reads per tenant per minute (default `3000`), and per tenant and client address (an IPv6 /64), counted first. The per-client window defaults to `600` when `TRUST_PROXY` is set and is off when it is not; set it explicitly to turn it on without `TRUST_PROXY`, `0` to turn it off |
| `USEROP_RECEIPT_RATE_LIMIT_PER_MINUTE` | — | the public receipt lookup (`GET /v1/userops/:hash/receipt`): requests per client IP per minute (default `1200`). Not overridable per tenant, because the route has no tenant |
| `GIANO_ENVIRONMENT` | ✓ | which environment this is: `dev`, `stg`, `prd`, `reference`, `e2e`, `local-infra`, `local-dev`, `local-sepolia` or `test`. Selects, from `services/wallet-api/src/environments.ts`, the console host platform admins sign in for and the init step's bootstrap platform admins. An environment with no console host (`reference`, `local-dev`, `local-sepolia`) registers no platform route, and so has no way to create a tenant |
| `PLATFORM_CHALLENGE_TTL_SECONDS`, `PLATFORM_SESSION_TTL_SECONDS`, `PLATFORM_RATE_LIMIT_PER_MINUTE` | — | platform admin sign-in tuning. The platform admins themselves are rows in the `platform_admins` table, managed by platform admins in the console's Admins tab |
| `PLATFORM_RPC_RATE_LIMIT_PER_MINUTE`, `PLATFORM_RPC_MAX_LOG_BLOCKS` | — | the platform chain read relay that paymaster-admin reads through: forwarded reads per platform admin session per minute (default `1200`), and the widest `eth_getLogs` range forwarded (default `10000`, at least `9000`) |

**Onboarding a tenant** happens at runtime, with no redeploy. wallet-api boots with no tenants
(and says so in its log); a Giano platform admin creates, edits, suspends and deletes them in
paymaster-admin's Platform area, through `/v1/platform/tenants`. Per tenant: `walletOrigin` (its
host is the **irreversible** RP ID), `rpName`, `expectedOrigins` (**every host must equal the rpId
or be a subdomain**), `allowedDappOrigins`, `corsOrigins` (dApp origins that poll the public
receipt endpoint cross-origin), `openRegistration` (`false` ⇒ registration gated by the tenant's
admin keys), admin keys (generated by the server and shown once), `policy` (per-tenant `USEROP_*`
overrides), `branding` (`name` and an optional `logoUrl`, served to the wallet by
`/v1/tenant-config`; the name falls back to `rpName`), `memberInvites`
(`{ enabled, ttlSeconds, fingerprintCheck }`).
Every write is validated against the RP/origin invariants, including that no origin is
claimed by two tenants. `slug`, `id`, `walletOrigin` and `rpId` are immutable; a deleted tenant's
slug and origins are never reused. `TENANTS_SEED` is retired and no longer read; see
[`PLATFORM-ADMIN-SPECS.md`](./PLATFORM-ADMIN-SPECS.md) §9, which also covers the init step's
`TENANT_FIXTURES` the local compose stacks use instead. DNS/TLS for the tenant's wallet host is yours to provision (see
[`INTEGRATION.md` §1](./INTEGRATION.md#1-dns--tls) for the DNS, TLS and edge-route requirements —
one set per tenant, because the wallet host is that tenant's RP ID).

### 5.5 wallet-web environment

wallet-web's nginx serves the SPA + `GET /config.json` and same-origin-proxies `/api` and
`/.well-known/webauthn` → wallet-api — and nothing else. Chain reads go through wallet-api's
`/api/v1/rpc/<chainId>` relay and bundler calls through `/api/v1/bundler/<chainId>`, so the wallet
origin holds no node or bundler URL. Env: `GIANO_CHAIN_ID`, `GIANO_WALLET_API_UPSTREAM`,
`GIANO_FACTORY_ADDRESS` / `GIANO_PAYMASTER_ADDRESS` (default from the registry),
`GIANO_NATIVE_CURRENCY_SYMBOL` / `GIANO_NATIVE_CURRENCY_DECIMALS` (what `value` is denominated in on
this chain, named on the review screen; default `ETH` / `18` — in the `GIANO_CHAINS` shape set
`nativeCurrency: { symbol, decimals }` on the descriptor instead). `GIANO_RPC_URL` /
`GIANO_BUNDLER_URL` exist only to dial a node or bundler directly in development.

No variable sets the dApp allowlist, the RP ID or the brand name. The wallet reads them from
wallet-api's `GET /v1/tenant-config` (as `/api/v1/tenant-config`), for the tenant that owns the
host the browser used. They come from the tenant row a platform admin edits in the console, so a
change applies on the wallet's next load, with no restart.

- Give each tenant's wallet its **own TLS host** — that host is the tenant's RP ID and must match
  the tenant's `walletOrigin`. WebAuthn requires a secure context.
- The node URL — API key included — lives only in wallet-api's `RPC_URL`; the wallet reads it through
  the relay, so it need not be CORS-enabled or safe to publish.
- **How many wallet-web containers you run is a topology choice**, not a fixed rule — one per
  tenant, or one shared. See §5.5a immediately below.

### 5.5a Two topologies: per-tenant container, or shared UI

Every tenant must have its own TLS host, because that host is its RP ID. Whether each host is its
own container is a separate question, and both answers are supported.

| | **Per-tenant container** | **Shared UI + tenant `CNAME`** |
| --- | --- | --- |
| Shape | one wallet-web per tenant, each on that tenant's host | one wallet-web; each tenant `CNAME`s their wallet host to it |
| Per-tenant `/config.json` | yes — chains and CSP rendered per container | no — one rendered config serves every host |
| Cost per tenant | container + TLS host + ingress route + tenant row | TLS certificate + DNS record + tenant row |
| Best for | a handful of tenants; strong per-tenant isolation; self-hosting one tenant | many tenants; onboarding that scales without a deploy |

Both rely on the same server-side tenancy: wallet-api resolves each request's tenant from `Origin`
(ceremonies) or `Host` (`/.well-known/webauthn`, `/v1/tenant-config`), so nothing about tenant
isolation in the database, policy, quotas or credentials differs between them.

In both topologies, each tenant's dApp allowlist, brand name and RP ID reach the stock wallet only
from wallet-api's `GET /v1/tenant-config` (§5.5), so tenants that share one container each get their
own values. On a host that is no tenant (a 404), or when the request fails, the wallet accepts no
dApp, takes the host name as RP ID and shows "Giano". wallet-api refuses every ceremony on
such a host anyway. wallet-api resolves the tenant by the request's `Host`, so this needs wallet-api
on the wallet's own origin (`GIANO_WALLET_API_URL=/api`, the default). wallet-api does not yet
enforce the allowlist server-side: the browser enforces it.

### 5.5b BYO Wallet (per tenant)

A tenant may serve its **own** SPA at its wallet origin instead of wallet-web — the RP ID doesn't
change, so existing passkeys keep working. A BYO UI builds on the same two packages wallet-web
uses (`@appliedblockchain/giano-wallet-core` for the provider + wallet-api injection,
`@appliedblockchain/giano-wallet-transport` for the popup host) and must reproduce:

- the runtime wiring — `createWalletApiInjection` → `createGianoProvider` (**keep real
  `estimateFeesPerGas`**; the 200-gwei fallback trips `AA31` on low-fee chains) → `TransportHost`
  with a **non-empty, fail-closed `allowedOrigins`**;
- the consent gate: `eth_requestAccounts` + every signing/tx method behind an explicit user
  approval screen that displays the pinned dApp origin, with the silent `giano_restoreAccount`
  session restore on fresh popups;
- the connect choice: never forward the application's `eth_requestAccounts` params to the provider. It
  reads `connectChoice` from them, so an application could choose how the user signs in. Replace them
  with your own `[{ connectChoice }]`, set from the button the user pressed (`'existing'`, `'new'`,
  `'other-passkey'`, or `null` for no choice), as the wallet-kit host does;
- what the device remembers: wallet-api does not tell a wallet with no registration grant whether
  an external user id exists, nor its passkeys. Pass `deviceHoldsPasskey` to
  `createWalletApiInjection` (persist a mark when `onSessionChanged` gives a token), so a connect
  with no choice signs a returning user in instead of creating a wallet, and
  `freshUserIdForNewWallet: true` when your external user ids are random. `createWalletRuntimes`
  does both;
- the name of a new passkey, if you accept one from the application (the connector's
  `passkeyUserName`). The provider never reads a name from the connect params. With the wallet-kit
  host, enable `appPasskeyNames` and show `connect.newPasskeyName` (see
  `packages/wallet-kit/README.md`). A wallet that calls the provider directly must build the name with
  wallet-kit's `passkeyName(brand, name)`, which puts the brand first and checks the application's
  part, and show the result to the user **before** it passes it as the second argument:
  `provider.request({ method: 'eth_requestAccounts', params: [{ connectChoice: 'new' }] }, { passkeyName })`.
  Pass it only when the user chose to create a wallet. The provider uses it as it is, with no check;
- the account the application expects (the connector's `loginHint` and `prompt`), if you support it. With
  the wallet-kit host, enable `accountSelection` and render what it adds (see
  `packages/wallet-kit/README.md`). Without the host, read both from the application's params yourself,
  with `loginHintOf` and `connectPromptOf` from wallet-transport, and compare the account before you
  answer the application. `connectChoice: 'new'` creates an account whoever is signed in, so send it
  only for a button that says so;
- the session lifecycle (G5): every client that sends the session passes the injection's
  `onUnauthorized`, so a `401` drops the token in one place; a `SessionEndedError` sends the user
  back to sign-in and answers a waiting dApp request with 4100, never 4001; offer sign-out
  everywhere (`injection.logoutAll()`); and never send credentialed requests, because wallet-api's
  CORS allows none;
- the serving contract: same-origin `/api` (and `/.well-known/webauthn`) proxy to wallet-api that
  **forwards `Origin` untouched and preserves the browser's `Host`** (tenant resolution depends on
  both), `frame-ancestors 'none'`, popup-only, TLS.

The complete working reference is **`e2e/wallet-byo/`** (~400 lines, framework-free, exercised in
CI end-to-end), with the serving contract in its `serve.mjs`.

### 5.6 Gas sponsorship (paymaster)

Two paymasters ship, and which one a deployment uses is a deliberate choice rather than a default:

| | `PermissivePaymaster` | `GianoPaymaster` |
| --- | --- | --- |
| Purpose | Test fixture — keeps sponsored-path tests simple | Real sponsorship, rule-enforced, billed |
| Decides anything | No, approves everything | Yes, per tenant, per transaction |
| Whose money | Whoever funded it | The tenant's own segregated balance |
| Charges a fee | No | Yes, a fixed fee per operation |
| Where it runs | Local development, test runs | Every real deployment |
| Configuration needed | None | Balance, allowlist, cost cap |

The permissive one exists so that a test whose subject is a token transfer does not need a funded
balance and a configured allowlist. It is refused in production three ways: it compiles from a
source root the published artifacts exclude, the address registry keeps it in a different field
(`testPaymaster`, not `sponsorshipPaymaster`) so no consumer can pass one where the other is meant,
and both `wallet-api` and `wallet-web` refuse to start with it configured under a production build.

#### How production sponsorship works

A tenant funds **its own** gas balance. When a user is about to transact, `wallet-api` checks the
operation against that tenant's rules and available balance; if both pass it signs an authorisation
the paymaster contract verifies **on chain**. No signature, no sponsorship — so a client that skips
Giano's backend entirely still cannot obtain it. Each operation debits the tenant for the gas it
consumed, plus a fixed platform fee credited to Giano, plus an overhead allowance covering network
costs the contract cannot observe at settlement.

The full design is in [`PAYMASTER-REQUIREMENTS.md`](./PAYMASTER-REQUIREMENTS.md) and
[`PAYMASTER-SPECS.md`](./PAYMASTER-SPECS.md). What follows is the runbook.

#### Deploying it

```sh
# 1. Deploy the implementation and the proxy (CreateX deploys and initialises it in one
#    transaction), with the wallet factory and implementation. `--role-admin` should be the
#    TimelockController, not an operational key — see below. Signed by the canonical deployer of
#    the chain's class, its key loaded from 1Password into this shell's environment only
#    (docs/key-ceremony.md); without the key the same command only verifies.
cd packages/contracts
pnpm deploy:cli core --rpc <url> \
  --role-admin 0x<timelock> --default-fee-wei 100000000000000

# 2. Grant roles, authorise the signing key, stake, register and fund tenants.
#    On a real deployment every grant goes through the timelock; this script is for a devnet or a
#    first-run testnet, where one account legitimately holds ROLE_ADMIN.
RPC_URL=<url> DEPLOYER_PRIVATE_KEY=0x... pnpm provision:paymaster -- \
  --signer 0x<sponsorship-signer> \
  --stake-eth 1 --unstake-delay 86400 \
  --tenant <tenant-uuid>:<withdraw-address>:<slug>:<fund-eth>

# 3. Verify the whole topology before pointing anything at it.
pnpm run doctor chain --rpc <url> --chain-id <id> \
  --sponsorship-paymaster 0x... --tenants <uuid>,<uuid> \
  --role-admin 0x<timelock> --signers 0x<signer>

# 4. Prove the service and the contract agree about the authorisation format. Worth running after
#    every deploy, every implementation upgrade and every key rotation — a byte-offset or
#    field-order mismatch between them is invisible until a tenant has funded a balance.
RPC_URL=<url> SPONSORSHIP_PAYMASTER_ADDRESS=0x... PAYMASTER_TENANT_ID=<uuid> \
  SPONSORSHIP_SIGNER_KEY_REF=0x... \
  pnpm --filter @appliedblockchain/giano-wallet-api verify:authorisation
```

A deployment is **not complete** until the paymaster is staked and at least one tenant balance is
funded. An unstaked validating paymaster is rejected by bundlers, which surfaces as something that
looks like a client bug; `giano-doctor chain` fails the exit code on both conditions rather than
warning, so it can gate a rollout.

#### `wallet-api` configuration

| Variable | Purpose |
| --- | --- |
| `SPONSORSHIP_ENABLED` | Master switch. Off means the sponsorship routes 404 and nothing is signed |
| `SPONSORSHIP_PAYMASTER_ADDRESS` | The production paymaster; defaults from the registry for known chains |
| `GIANO_DEPLOYMENT_CLASS` | `development` \| `testnet` \| `production`. **Required, no default** — it is what gates the signer below. Not `NODE_ENV`: a testnet deployment runs as a production build, and testnet is where a local key is allowed |
| `GIANO_KEY_CUSTODY` | Unset, or `tee`: wallet-api runs inside a measured trusted execution environment (a TDX confidential VM, for example), and the operator creates the sponsorship key inside it and passes it to wallet-api there. Only then does a `production` deployment accept a local key. `GIANO_ENVIRONMENT=reference` only. wallet-api does not create the key and cannot check the claim. On an ordinary host it gives the key no protection, so never set it there. With `tee`, the environment always chooses the sponsorship signer, and wallet-api refuses a switch in paymaster-admin. Set it in every install that runs in a TEE: without it, a platform admin can switch to a key outside the TEE. If a signer is already stored, first follow "Set `GIANO_KEY_CUSTODY=tee` after a switch" in [`docs/SPONSORSHIP-SIGNER-RUNBOOK.md`](../docs/SPONSORSHIP-SIGNER-RUNBOOK.md) |
| `SPONSORSHIP_SIGNER_KEY_REF` | The environment's signer. The format gives the kind, and wallet-api refuses to start with any other value. **KMS key:** the key ARN of an AWS KMS `ECC_SECG_P256K1` signing key, `arn:aws:kms:<region>:<account>:key/<key id>`. A key ARN, never an alias ARN. The region comes from the ARN, and the credentials from the runtime role (on ECS the task role, with `kms:Sign` and `kms:GetPublicKey` on this key), never from static keys. wallet-api checks the key's address against each paymaster's signer set, and refuses sponsorship on a chain until the address is confirmed there. **Local key:** a 32-byte hex private key. **Refused when `GIANO_DEPLOYMENT_CLASS=production`**, unless `GIANO_KEY_CUSTODY=tee`. **No key:** in a TEE, wallet-api refuses to start. Outside a TEE it starts, answers 503 on `/readyz` and refuses sponsorship until a platform admin sets a key, or you set it here and restart. Check plain `/readyz` after a rollout: the Helm readiness probe calls `/readyz?signer=skip`, which does not check the signer. Outside a TEE, a signer stored with paymaster-admin comes before this variable ("Rotate the signing key" below) |
| `SPONSORSHIP_WALLET_MANAGEMENT_CAP_WEI` | Platform cap on one wallet-management operation. Wallet management is sponsored whatever a tenant's allowlist says, so this is the bound on the one spend path a tenant cannot close. Tenants may lower it for themselves, never raise it |
| `SPONSORSHIP_VALIDITY_SECONDS` | `validUntil` window. Minutes, not hours |
| `SPONSORSHIP_RESERVATION_TTL_SECONDS` | Must exceed the validity window |
| `SPONSORSHIP_FEE_MARGIN_PERCENT` | How far above the chain's live fees a sponsored operation's fees may be, in percent (default 500, at least 100). `pm_getPaymasterData` refuses more with `cost-exceeds-cap` (rule `fee-sanity`), so a session holder cannot have a fee at the static caps signed and keep the difference as the operation's own bundler. The published wallets price at 1.2 × base fee + the suggested tip and are not refused |
| `SPONSORSHIP_MIN_PRIORITY_FEE_CAP_WEI` | A priority fee up to this passes whatever the node suggests (default 1000000, 0.001 gwei). For chains whose suggested tip is 0 or near it. Raise it when wallets read fees from a provider that suggests more than wallet-api's node |
| `SPONSORSHIP_PVG_MARGIN_PERCENT` | On a chain that is not OP Stack, the margin over the `preVerificationGas` an operation of its size needs (default 200; at least 110, or `0` to turn the bound off, for a chain of type `default` whose bundler prices an L1 data fee into it). Rule `pre-verification-gas-sanity` |
| `SPONSORSHIP_RATE_LIMIT_PER_MINUTE` | Per tenant; its own budget so pre-flight traffic cannot hammer the signer |
| `SPONSORSHIP_RATE_LIMIT_PER_USER_PER_MINUTE` | Per user of a tenant (default 40, `0` turns it off), counted before the tenant's window so one user cannot spend it for the others. The stock wallet makes 3 calls per transaction |
| `SPONSORSHIP_EMERGENCY_STOP` | Stops issuance immediately, without a restart |
| `PAYMASTER_WATCHER_ENABLED`, `..._POLL_MS`, `..._CONFIRMATIONS` | Event ingestion and settlement |
| `PAYMASTER_WATCHER_LOCK_RETRY_MS` | How often a standby replica retries the watcher lock (default 10 s). One replica per chain holds it; after a rolling deploy the new replica takes over within this interval of the old one draining |
| `PAYMASTER_RECONCILE_INTERVAL_MS` | How often the accounting invariant is checked |
| `PAYMASTER_LOW_BALANCE_DEFAULT_WEI` | Alert threshold for tenants that set none |

The fee, the overhead allowance, the penalty rate, the signer set, the pause state and tenant
registration are deliberately **not** here. They are on-chain state, changed through the contract's
roles — which is what makes them auditable by a tenant rather than something they have to take
Giano's word for.

`wallet-web` takes `GIANO_SPONSORSHIP_MODE` (`service` | `test-paymaster` | `off`) and
`GIANO_PAYMASTER_SERVICE_URL`. `GIANO_PAYMASTER_ADDRESS` keeps its old meaning: the permissive
paymaster, dev path only.

#### Who holds what (and why it is split)

The contract has **no owner and no superuser**. Each privileged action has its own role:

| Role | May do | Notably may **not** |
| --- | --- | --- |
| `SIGNER_ADMIN_ROLE` | Add and revoke sponsorship signing keys | Move any funds |
| `FEE_ADMIN_ROLE` | Set the fee and per-tenant overrides | Collect the fees it sets |
| `FEE_COLLECTOR_ROLE` | Withdraw accrued treasury, capped at what accrued | Change the rate; touch tenant balances |
| `STAKE_ADMIN_ROLE` | Add, unlock and withdraw the stake | Touch the deposit or any balance |
| `TENANT_ADMIN_ROLE` | Register, enable and disable tenants | Move a registered tenant's funds; change where it withdraws to |
| `WITHDRAW_ADDRESS_ADMIN_ROLE` | Change a tenant's withdrawal address (timelocked) | Move funds; onboard tenants |
| `PARAM_ADMIN_ROLE` | Set the overhead allowance and limits | Move funds |
| `PAUSER_ROLE` | Halt new sponsorships | Move funds; alter configuration |
| `UPGRADER_ROLE` | Replace the implementation | — (see the custody note below) |
| `ROLE_ADMIN` | Grant and revoke every role above, including itself | — |

Role separation is only real if whoever administers roles cannot grant themselves the role they are
separated from. So `ROLE_ADMIN` is held by **one** address — an OpenZeppelin `TimelockController`
whose proposers are a Safe — and `DEFAULT_ADMIN_ROLE` is never granted at all. Every grant is then
queued publicly and executable only after the delay.

**Review this on-chain, periodically, not on paper.** `giano-doctor chain --role-admin <timelock>
--signers <keys>` asserts that `ROLE_ADMIN` and `UPGRADER_ROLE` are held by the timelock and by
nothing else, that nobody holds `DEFAULT_ADMIN_ROLE`, and that the live signer set is exactly what
you expect. A role separation that exists in a document and not on chain is worse than none,
because it is relied upon.

#### Routine operations

**Rotate the signing key** — no downtime. Both keys are signers in the middle. How you switch depends
on the install.

*With paymaster-admin, outside a TEE* (the `infra/iac` workspaces, and a Self-Hosted Deployment with
`GIANO_CONSOLE_DOMAIN`): follow
[`docs/SPONSORSHIP-SIGNER-RUNBOOK.md`](../docs/SPONSORSHIP-SIGNER-RUNBOOK.md). A signer admin adds the
new address on each paymaster, a platform admin switches the key in paymaster-admin's *Sponsorship
signer* tab, and the signer admin removes the old address after the time the tab gives. No redeploy.
The environment does not switch the key: `SPONSORSHIP_SIGNER_KEY_REF` chooses the signer before the
first switch only. After it, a change to this variable does not switch the key, and wallet-api logs a
warning at boot. One exception: while the stored signer is the local key, wallet-api still takes that
key from the environment. A change to the local key, or its removal, then stops every sponsorship
until a platform admin switches the signer.

*With the environment* (a Self-Hosted Deployment with no paymaster-admin and no stored signer, or any
install in a TEE, `GIANO_KEY_CUSTODY=tee`): wallet-api signs with the environment's signer. In a TEE this
is always so, and wallet-api refuses a switch in paymaster-admin:

```sh
# 1. Add the new key on chain: addSigner(<new>), SIGNER_ADMIN_ROLE. An immediate role: the timelock
#    does not delay it.
# 2. Point the service at the new key: SPONSORSHIP_SIGNER_KEY_REF=<new>, then roll.
#    For a KMS key, <new> is the new key's ARN. Never move a KMS alias to the new key instead.
#    During the roll, old and new replicas each sign with their own key, and both are signers.
# 3. Verify the new key is accepted.
pnpm --filter @appliedblockchain/giano-wallet-api verify:authorisation   # with the new key
# 4. removeSigner(<old>), SIGNER_ADMIN_ROLE. Not before the largest SPONSORSHIP_VALIDITY_SECONDS
#    that an old replica used, plus one minute, after the last old replica stopped.
```

**Stop sponsorship immediately.** Two independent levers, and they stop different things:

| Lever | Stops | Does not stop |
| --- | --- | --- |
| `SPONSORSHIP_EMERGENCY_STOP=true` | This service issuing new authorisations | An authorisation already issued, or a leaked key |
| `pause()` on the contract (`PAUSER_ROLE`) | Every sponsorship, including from a leaked key | Tenant withdrawal — deliberately |

Reach for the config switch first (it is instant and needs no signature) and `pause()` when a key
may be compromised. Neither traps tenant funds: withdrawal stays open through both, because a pause
is for halting sponsorship and must never become a freeze.

**Change the fee.** `setDefaultFee` for the deployment, `setTenantFee` for one tenant, both
`FEE_ADMIN_ROLE`. The rate in force is pinned into each authorisation, so a change cannot alter what
an already-authorised operation charges — in either direction.

**Withdraw the treasury.** `withdrawFees(to, amount)`, `FEE_COLLECTOR_ROLE`, capped at what has
accrued. That cap is what keeps the withdrawal path away from tenant balances: they share one
EntryPoint deposit, so without it this function would reach customer money.

**The unstaking delay.** `unlockStake()` starts it and blocks new sponsorship acceptance by bundlers
once the stake is unlocked; `withdrawStake(to)` only works after the delay elapses. Plan a paymaster
retirement around it rather than discovering it.

**Clock synchronisation is a deployment requirement.** `validUntil` / `validAfter` are absolute
seconds compared against block timestamps. A signing host whose clock drifts issues authorisations
that are already expired or not yet valid, and the symptom is an unexplained `AA32`-shaped failure
that looks nothing like a clock problem. Run NTP and alert on drift.

#### Monitoring

| Metric | Alert on |
| --- | --- |
| `giano_paymaster_invariant_breach` | **1 — page immediately.** Claims exceed the deposit: this is an insolvency |
| `giano_paymaster_invariant_slack_wei` | Growing faster than the overhead model predicts — tenants are being overcharged |
| `giano_tenant_deficit_wei` | Any non-zero value: the pooled deposit absorbed a shortfall for one tenant |
| `giano_tenant_available_wei` | Below the tenant's threshold — tell the tenant *and* the operator |
| `giano_paymaster_reconciliation_divergence_wei` | Any positive value: an unexplained drawdown, the signature of a leaked signing key |
| `giano_paymaster_drifted_tenants{chain}` | Reported, not paged by default: this deployment's tenants whose registry, ledger and paymaster disagree. Absent while no current drift pass stands. `GET /v1/platform/drift` says which and how |
| `giano_paymaster_unknown_tenants{chain}` | Tenants on the paymaster with no registry row: on a shared paymaster, another deployment's |
| `giano_sponsorship_decisions_total{outcome="refused"}` | A refusal-rate spike for one tenant, which usually means a rule change went wrong |
| `giano_sponsorship_signatures_total{key_id}` | Any signature from an unexpected `key_id`; signing stopping entirely |
| `giano_sponsorship_unavailable_total` | Signer, HSM or database failures — an outage, not a misconfiguration |
| `giano_paymaster_watcher_lag_blocks` | Watcher stalled: settlements queue and balances go stale |
| `giano_paymaster_watcher_lag_seconds` | Passes keep failing, for example on `eth_getLogs` errors: the block lag keeps its last value, this one grows. It counts from the last completed pass, or from when the replica took the chain lock, and is absent on a replica that does not hold it |
| `giano_paymaster_watcher_active` | Sum across replicas is 0 for a chain for more than a few minutes: nobody is watching it, and the invariant and drawdown checks have stopped |

The invariant is the one to understand: `Σ tenant balances + treasury ≤ deposit`. It is "at most"
deliberately — the overhead allowance over-charges slightly, so the ledger falls a little faster
than the deposit and the residue is unattributed slack. Slack is safe; a breach is not, because it
means one tenant's claim is payable only out of another's funds.

#### Custody: what Giano can and cannot do with tenant funds

State this to tenants plainly rather than letting the shorter version stand:

- **No role in the table above can move a tenant's balance** — individually or in combination. Only
  the tenant's own registered withdrawal address can, and it can do so even while the paymaster is
  paused.
- **The upgrade authority can.** An upgrade can replace the logic that enforces everything above,
  including the withdrawal restriction. This is a trust position, not a technical safeguard.
- **What constrains it:** `UPGRADER_ROLE` is held by the timelock, whose proposers are a Safe, so
  every upgrade is queued publicly and executable only after a published delay — long enough for a
  tenant that objects to withdraw its balance first. There is no bypass, including for changes
  presented as urgent.
- **A tenant that loses its withdrawal key strands that balance permanently**, because by design
  nobody else can move it. Rotation via `setTenantWithdrawAddress` (`WITHDRAW_ADDRESS_ADMIN_ROLE`, held by the
  timelock in production, so a rotation waits its published delay) exists and should be used
  *before* a key is lost.

"Giano cannot take your funds" is therefore true of Giano's day-to-day operation and conditional on
the upgrade controls. Anything stronger would be a claim the architecture does not support.

#### Onboarding a tenant

1. A platform admin creates the tenant in the console's Platform area. Its `id` is what the paymaster
   keys the tenant's balance on, so it is the id to register on chain; pass an `id` on create only
   for a tenant already registered on chain under a fixed one.
2. `registerTenant(id, withdrawAddress, slug)` on chain (`TENANT_ADMIN_ROLE`) — the create dialog
   offers it as the next step. The withdrawal address is the tenant's, and only it can withdraw.
3. The tenant funds `depositFor(<id>)` on the paymaster. `GET /v1/admin/sponsorship/balance` returns
   the address and the exact call.
4. The tenant writes its rules through `PUT /v1/admin/sponsorship` with its own admin key. Until it
   does, it sponsors nothing — which is correct, and worth saying in the onboarding email so it does
   not read as "sponsorship is broken".
5. Verify: `giano-doctor chain --tenants <id>` and one real sponsored transaction.

### 5.7 Reference stacks

- `deploy/docker-compose.reference.yml` — the client-project template (postgres + wallet-api +
  wallet-web from published images) with a fully commented env matrix.
- `deploy/helm/giano` — Helm chart: wallet-api (+ migrations hook), wallet-web, optional bundler,
  contracts-deployer pre-install Job, ingress. Each workload reads only its own k8s Secret:
  `walletApi.existingSecret` holds `DATABASE_URL`, `GIANO_DEPLOYMENT_CLASS` and, when the class is
  `testnet` or `production`, `METRICS_BEARER_TOKEN` (at least 16 characters), plus wallet-api's
  optional secrets (the migrations Job reads only its `DATABASE_URL`); `bundler.existingSecret`, a separate Secret, holds
  `BUNDLER_EXECUTOR_PRIVATE_KEYS` if the bundler is enabled (`ALTO_EXECUTOR_PRIVATE_KEYS` is refused
  at boot). The deployer Job loads no Secret; at most it reads its RPC URL from one key of one
  (`deployer.rpcUrlSecret`). The in-chart bundler reads the same chain list as
  wallet-api (`config.chains`, or the single-chain scalars as a one-entry document). An RPC URL that
  carries a provider key never goes in the values, which are rendered into the manifests as plain env
  values (and a literal env value overrides the Secret's): for a single chain leave `config.rpcUrl`
  empty and put `RPC_URL` in `walletApi.existingSecret`; for several, set `config.chainsFromSecret=true`
  and put the whole `GIANO_CHAINS` document in that Secret; the bundler then reads its copy from
  `bundler.existingSecret` (`bundler.chainsSecretKey`). Every workload runs with a restrictive
  `podSecurityContext` / `securityContext` by default (non-root, no privilege escalation, all
  capabilities dropped, `RuntimeDefault` seccomp, and a read-only root filesystem everywhere but
  wallet-web, whose entrypoint renders its configuration at start); each is overridable per workload.
  `networkPolicy.enabled=true` adds ingress NetworkPolicies: the bundler accepts 4337 from wallet-api
  only, wallet-api and wallet-web accept 8080 from each other as needed and from the peers in
  `networkPolicy.ingressFrom` (the ingress controller, the metrics scraper). It is off by default
  because those peers differ per cluster, and it needs a CNI that enforces NetworkPolicy. `serviceMonitor.enabled=true` for Prometheus scraping.

### 5.8 Transaction display mappings (what users read before they sign)

The wallet's review screen explains a transaction in words — "Send 10.5 USDC to 0x1234…abcd" — and
shows raw calldata **only** when it cannot. What it can explain is decided by *mappings*: one
[ERC-7730 clear-signing descriptor](https://eips.ethereum.org/EIPS/eip-7730) per contract, published
by the tenant through its admin key. One descriptor covers every call of a function on that contract,
so a tenant writes one entry per contract, not per transaction.

Without any mapping the wallet still describes native transfers, and calls whose selector matches a
standard ERC-20 / ERC-721 function — flagged as *generic*, because a selector proves nothing about
the contract. Anything else is shown as "This transaction cannot be explained", with the
selector, the contract and the raw data, and no guessed function name.

**Publish a mapping** (per chain, per contract, full replace, validated on write):

```bash
curl -X PUT "$API/v1/admin/tx-mappings/0x833589fcd6edb6e08f4c7c32d4f71b54bda02913?chainId=8453" \
  -H "authorization: Bearer $ADMIN_KEY" -H "content-type: application/json" \
  --data @usdc.erc7730.json
```

A complete `usdc.erc7730.json` (the ABI **must** be inline — the service fetches nothing):

```json
{
  "$schema": "https://eips.ethereum.org/assets/eip-7730/erc7730-v1.schema.json",
  "context": {
    "contract": {
      "deployments": [{ "chainId": 8453, "address": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913" }],
      "abi": [
        { "type": "function", "name": "transfer", "stateMutability": "nonpayable",
          "inputs": [{ "name": "to", "type": "address" }, { "name": "value", "type": "uint256" }],
          "outputs": [{ "name": "", "type": "bool" }] }
      ]
    }
  },
  "metadata": { "owner": "Circle", "contractName": "USD Coin" },
  "display": {
    "formats": {
      "transfer(address to, uint256 value)": {
        "intent": "Send USDC",
        "interpolatedIntent": "Send {value} to {to}",
        "fields": [
          { "path": "value", "label": "Amount", "format": "tokenAmount", "params": { "tokenPath": "@.to" } },
          { "path": "to", "label": "Recipient", "format": "addressName" }
        ]
      }
    }
  }
}
```

Function keys are human-readable signatures or raw selectors (`"0xa9059cbb"`); field paths name the
function's inputs, the call container (`@.to`, `@.value`) or metadata (`$.metadata.…`); formats are
`raw`, `amount`, `tokenAmount`, `addressName`, `date`, `duration`, `unit`, `enum`, `chainId`,
`nftName`, `tokenTicker`. The [public registry](https://github.com/ethereum/clear-signing-erc7730-registry)
holds descriptors for common tokens and protocols; inline their ABI and they publish unchanged.

**What a rejection looks like** — one issue per violation, each with its JSON path, and nothing
stored:

```json
{ "error": "validation", "message": "transaction mapping is not valid",
  "issues": [{ "path": "display.formats.transfer(address to, uint256 value).fields[1].path",
               "message": "\"recipient\" does not name an input of transfer(address,uint256) (inputs: to, value)" }] }
```

The descriptor's `deployments` must include the `(chainId, contract)` it is stored under; bodies
over 64 KiB are refused. The rest of the surface: `GET /v1/admin/tx-mappings?chainId=` (list, with a
`valid` flag per row — a stored descriptor that no longer passes validation is flagged here and **not
served**), `GET|DELETE /v1/admin/tx-mappings/:contract`, `GET /v1/admin/tx-mappings/history` (who
changed what, by admin-key hash). The wallet reads `GET /v1/tx-mappings?chainId=` by Origin, no
session, cached for a minute.

The formatting itself is `@appliedblockchain/giano-tx-describe`, a library with no dependency on any
other Giano package, so a bring-your-own wallet, a back-office tool or a test can produce the same
description from the same descriptor (see its README).

---

## 6. Part D — Verify & operate (`giano-doctor`)

`giano-doctor` is a CLI (shipped in this repo) that verifies a chain's Giano deployment and inspects
individual wallets. It **probes the chain live** (contract code, deposits, P-256 support) and exits
non-zero on any critical failure, so it works as a pre-flight or CI gate.

> Invoke it with `pnpm run doctor` (not `pnpm doctor` — that hits pnpm's built-in command).

**Verify a chain's deployment:**

```sh
pnpm run doctor chain --rpc <url> --chain-id <id> \
  [--factory 0x..] [--sponsorship-paymaster 0x..] [--test-paymaster 0x..] \
  [--tenants <uuid,uuid>] [--role-admin 0x..] [--signers 0x..,0x..] [--executor 0x..] \
  [--profile <name|file>]
```
Checks: RPC reachable and chain id matches; EntryPoint v0.9, factory, and implementation have code,
and that code is a release's (matched by release fingerprint), with the factory cloning the
registered implementation; executor native balance (if given); and P-256 support (RIP-7212
precompile → FreshCryptoLib verifier → none). It reports whether each address is its network
class's deterministic address; with `--profile` it fails on a mainnet deviation the deployment
record does not list.

For the **sponsorship paymaster** it additionally checks — failing the exit code, not warning —
that the proxy has code and its implementation matches the registry; that it is **staked** and its
deposit is above the low-water mark; that the accounting invariant holds and at least one listed
tenant is funded; that nobody holds `DEFAULT_ADMIN_ROLE` and that `ROLE_ADMIN` / `UPGRADER_ROLE` are
held by the expected timelock and nothing else; and that the live signer set is exactly the expected
keys. Pass `--tenants`, `--role-admin` and `--signers` to turn those from reports into assertions.
A permissive test paymaster found on a production chain is a failure.

Addresses default from flags → env (`FACTORY_ADDRESS`, `SPONSORSHIP_PAYMASTER_ADDRESS`,
`PAYMASTER_ADDRESS`, `ENTRYPOINT_ADDRESS`) → the contracts registry for known chains. Example
output:

```
Contracts
  ✓ EntryPoint v0.9 deployed: 0x433709009B8330FDa32311DF1C2AFA402eD8D009
  ✓ GianoSmartWalletFactory deployed: 0x9c01925D07527A7920031196396A9c37421715A2
  ✓ factory runs release code: GianoSmartWalletFactory v2
  ✓ GianoSmartWallet implementation deployed: 0x44EF48A4BEaD5571B3B13b81400EA7930e5810D6
  ✓ factory clones the registered wallet implementation: 0x44EF48A4BEaD5571B3B13b81400EA7930e5810D6
  ✓ implementation runs release code: GianoSmartWallet v2
Address placement
  • factory is the testnet deterministic address: 0x9c01925D07527A7920031196396A9c37421715A2
  • walletImplementation is the testnet deterministic address: 0x44EF48A4BEaD5571B3B13b81400EA7930e5810D6
Passkey (P-256) verification support
  ✓ P-256 via RIP-7212 precompile: cheap on-chain verification (0x100)
doctor: all critical checks passed
```

**Inspect a wallet** — by address, or counterfactually from a passkey public key:

```sh
pnpm run doctor wallet --rpc <url> --chain-id <id> --address 0x..
pnpm run doctor wallet --rpc <url> --chain-id <id> --factory 0x.. --pubkey <x>,<y> [--nonce 0]
```
Reports the (counterfactual) address, whether it is deployed, its native balance, its EntryPoint
nonce, and — once deployed — its `MultiOwnable` owners (each classified as an ECDSA address or a
P-256 passkey).

**Other operational surfaces:**

- **Health:** wallet-api `GET /healthz` (liveness), `GET /readyz` (DB ping), `GET /v1/version`;
  wallet-web `GET /`; bundler `GET /health` (per chain; 200 while any chain is ready).
- **User Operation status:** `GET /v1/userops/:hash` (authenticated, DB status + policy audit) and public
  `GET /v1/userops/:hash/receipt` (on-chain receipt — this is what the SDK polls).
- **Metrics:** wallet-api `GET /metrics` (Prometheus; bearer-gated by `METRICS_BEARER_TOKEN`). The
  token is required when `GIANO_DEPLOYMENT_CLASS` is `testnet` or `production`, because per-tenant
  volumes are not public data; only a `development` deployment may leave it unset. Every metric carries a
  `tenant` label (the slug): `giano_userop_relayed_total{status,tenant}`,
  `giano_userop_policy_rejections_total{rule,tenant}`, `giano_ceremony_failures_total{kind,tenant}`,
  `giano_userop_relay_seconds{tenant}`, and **`giano_cross_tenant_rejections_total{kind,tenant}`**
  (kind ∈ `credential|challenge|session`) — **alert on any increase**: it means RP resolution is
  broken or someone is probing across tenant boundaries. Other suggested alerts: policy-rejection
  spikes (probing), any `rule="tenant-policy"` rejection (a stored tenant policy no longer parses, so
  that tenant's relay is down), fee-cap rejections (`rule=~"max-fee-cap|priority-fee-cap"`, by chain), ceremony-failure spikes (broken RP config/attack), relay `failed` ratio, low
  bundler-executor balance.
- **Related Origin Requests (ROR):** share passkeys across multiple app origins under one tenant's
  RP ID via `GET /.well-known/webauthn` (Host-scoped — each wallet origin serves only its own
  tenant's document) and the tenant-scoped admin ROR endpoints — see
  [`README-ROR.md`](../README-ROR.md).

---

## 7. Part E — Production checklist

- [ ] **Secrets** in a secret manager, referenced via Helm `walletApi.existingSecret` and
      `bundler.existingSecret` (two separate Secrets) — never inline.
      The deployer Job loads no Secret whole (at most its RPC URL, `deployer.rpcUrlSecret`) and never
      the Canonical Deployer's key. A keyed RPC URL comes from those Secrets too, never from
      `config.rpcUrl` or `config.chains`.
- [ ] **NetworkPolicy on** (Helm `networkPolicy.enabled=true` with `networkPolicy.ingressFrom` naming
      your ingress controller and metrics scraper, on a CNI that enforces it): the in-chart bundler's
      JSON-RPC is unauthenticated, and without a policy every pod in the cluster can reach it.
- [ ] **Each tenant's `walletOrigin` chosen deliberately** — its host is the RP ID, which is
      irreversible; passkeys bind to it forever.
- [ ] **Registration closed** (tenant `openRegistration: false`) with the tenant's `adminKeys`
      set; your backend calls `/v1/webauthn/options` server-to-server with the tenant's key.
      Your backend asks for `kind: "registration"` only for a new user, or for one whose passkeys
      were all removed. For a user who holds an active passkey, wallet-api returns
      `409 already-registered`: that user adds a device through a pending addition
      ([`INTEGRATION.md` §6](./INTEGRATION.md#6-tenants)).
      With open registration, `/v1/webauthn/options` says nothing about a user to a caller
      without the admin key: no `409`, no credential ids, the same answer for a known and an
      unknown id. Anyone can still register an id nobody uses, so an open tenant needs external
      user ids that cannot be guessed.
- [ ] **Relay Policy** reviewed: each chain's Relay Policy in paymaster-admin (*Relay policy*) shows no
      problems, fee caps set for every chain wallet-api has no default for, plus per-tenant `policy`
      overrides; paymasters pinned per tenant. In production a chain with a field nothing decides
      has its operations refused (wallet-api README, "Relay policy").
- [ ] **Origins locked down:** each tenant's `expectedOrigins`, `allowedDappOrigins` and
      `corsOrigins` to its real hosts only. dApp does **not**
      send `COOP: same-origin`.
- [ ] **TLS** on both the wallet host and the dApp host.
- [ ] **Bundler executor funded and monitored** (alert on low balance); paymaster deposit funded.
- [ ] **`GIANO_DEPLOYMENT_CLASS=production`** set explicitly. It has no default on purpose: it is what
      refuses an environment-variable signing key, and a default that happened to be permissive is
      exactly how such a key reaches production.
- [ ] **`METRICS_BEARER_TOKEN`** set (at least 16 characters) and given to your Prometheus scraper.
      wallet-api refuses to boot without it outside `development`.
- [ ] **Gas sponsorship** (if enabled): `SPONSORSHIP_SIGNER_KEY_REF` set to
      the key ARN of an AWS KMS `ECC_SECG_P256K1` key, and its address in each paymaster's signer set — a
      local key is refused for a production deployment class, and this key authorises spending against
      customer funds.
      The one exception is a self-hosted wallet-api inside a measured TEE, where the operator creates
      the key inside the TEE (`GIANO_KEY_CUSTODY=tee`, `GIANO_ENVIRONMENT=reference` only).
- [ ] **`SPONSORSHIP_WALLET_MANAGEMENT_CAP_WEI` calibrated for this chain.** Wallet management is
      sponsored whatever a tenant lists, so this cap is what bounds it. Sized for a passkey addition
      at this chain's fee levels — too tight refuses account recovery, too loose leaves a tenant's one
      unclosable spend path unbounded.
- [ ] **`ROLE_ADMIN` and `UPGRADER_ROLE` held by the timelock and nothing else**, `DEFAULT_ADMIN_ROLE`
      held by nobody, verified on chain with `giano-doctor chain --role-admin`. Not on paper.
- [ ] **Paymaster staked** and at least one tenant balance funded — a deployment is not complete
      otherwise, and an unstaked validating paymaster fails in a way that looks like a client bug.
- [ ] **The overhead allowance calibrated for this chain** (`postOpGasAllowance`, `penaltyBps`),
      and the invariant slack watched afterwards: slack that grows too fast means tenants are being
      overcharged, and slack that shrinks means an unexplained drawdown.
- [ ] **`verify:authorisation` passes** against the deployed paymaster — after deploy, after every
      implementation upgrade and after every key rotation.
- [ ] **NTP on the signing hosts**, with drift alerting: a drifted clock issues authorisations that
      are already expired, and the symptom looks nothing like a clock problem.
- [ ] **The custody limits documented for tenants** — that no role can take their funds, that the
      upgrade authority can, and what constrains it. Tenants are trusting the upgrade process.
- [ ] **Validate the full create → sign → submit flow against your chosen bundler on the target
      chain** — self-hosted bundler compatibility on public networks should be confirmed per chain.
- [ ] **`giano-doctor chain` passes** against the production RPC.
- [ ] **Upgrade order** understood: wallet-api (with migrations) → wallet-web → connector; roll back in
      reverse; never run web/SDK newer than the wallet-api. See [`COMPATIBILITY.md`](../COMPATIBILITY.md).
      One exception: for 10.0.0, on tenants with open registration, the wallet (wallet-web, or a
      wallet built on wallet-kit) is upgraded before wallet-api
      ([`INTEGRATION.md` §10](./INTEGRATION.md#10-upgrade-runbook)).
- [ ] **Rotate** the committed demo bundler keys (repo-history task).

---

## 8. Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| `heap out of memory` on build | not expected since the TypeScript 7 port (peak ~1.5 GB for a full `pnpm build`, measured Oct 2026); report the failing command rather than raising `--max-old-space-size` |
| `http://app.localhost` refuses the connection | nothing holds port 80 — start the relay (`pnpm -F @appliedblockchain/giano-e2e portless:port80`) or run the proxy on 80 under sudo. See [`e2e/README.md`](../e2e/README.md) |
| A demo address returns a portless **404** | the routes are not registered — `pnpm -F @appliedblockchain/giano-e2e portless:up`; inspect with `portless:list` |
| A demo address returns **502** | the route is registered but its port is dead — the compose stack or that host fixture is not running |
| dApp rejected as an unknown origin after a rename | the `TENANT_FIXTURES` in `deploy/docker-compose.e2e.yml` must match the names in `e2e/origins.mjs` — and renaming a *wallet* name also changes that tenant's RP ID |
| Popup never opens / `POPUP_BLOCKED` | call wallet methods from a user gesture; remove `COOP: same-origin` from the dApp (use `same-origin-allow-popups`) |
| Handshake times out | dApp COOP severed `window.opener`; or the tenant's `allowedDappOrigins` (console) does not list the dApp origin; or the wallet is framed, or the handshake came from a window that did not open the popup (both are ignored) |
| tenant create/edit refused, or the `init` service fails: `origin … is not valid for rpId` | every tenant `expectedOrigins` host must equal that tenant's rpId or be a subdomain of it |
| ceremony calls return `403 unknown-tenant` | the request's `Origin` header matches no active tenant's `walletOrigin`/`expectedOrigins` — check the tenant in the console's Platform area (is it suspended?) |
| wallet-api won't boot: `chain … not in the registry` | set `ENTRYPOINT_ADDRESS` and `FACTORY_ADDRESS` explicitly |
| `giano-doctor` reports P-256 unavailable | deploy the verifier with `pnpm deploy:cli p256 --rpc <url>` in `packages/contracts` (chain has no RIP-7212 and no FCL verifier) |
| Sponsored tx never lands | check `giano-doctor chain` — paymaster deposit or executor balance likely low; check `giano_userop_policy_rejections_total` and `GET /v1/userops/:hash` |
| Wallet shows "this app does not cover fees for this contract" | the contract is not on that tenant's allowlist — `GET /v1/admin/sponsorship`, then `PUT` an updated `allowlist` |
| Every sponsorship refused as `sponsorship-disabled` | that tenant has no configuration, which is the correct default — it must `PUT /v1/admin/sponsorship` once |
| Every sponsorship refused as `insufficient-balance` on a funded tenant | the tenant's `id` in wallet-api does not match the id it was registered under on chain, so the service is billing a tenant the contract has never heard of |
| Sponsorship refused as `tenant-in-deficit` | a settlement exceeded the balance; `depositFor` clears the deficit and unblocks the tenant. Investigate why — the reservation ledger should have prevented it |
| `AA34 signature error` on a sponsored op | the service and the contract disagree about the authorisation format, or the signing key is not in the on-chain signer set. Run `verify:authorisation` |
| `AA32 expired or not due` on a sponsored op | clock drift on the signing host, or a reservation TTL shorter than the validity window |
| Balances stay at zero after bring-up | the watcher is not running (`PAYMASTER_WATCHER_ENABLED`) — balances are reconciled from the contract on each pass |
| `giano_paymaster_invariant_breach 1` | **stop issuing sponsorships.** Claims exceed the deposit; this is an insolvency, not an accounting nit |
| `pnpm doctor` prints "Unknown option: recursive" | use `pnpm run doctor` — `doctor` is a pnpm built-in |

---

## 9. Reference index

| Doc | Covers |
| --- | --- |
| [`README.md`](../README.md) | project overview, local dev options (A/B/C), running the tests |
| [`INTEGRATION.md`](./INTEGRATION.md) | concise ops runbook: DNS/TLS, proxy rules, per-container env, upgrade |
| [`COMPATIBILITY.md`](../COMPATIBILITY.md) | single-version policy, upgrade order, compatibility guarantees |
| [`GIANO-VS-COINBASE.md`](../GIANO-VS-COINBASE.md) | why self-host vs. the Coinbase stack: lock-in, cost, chains |
| [`TRANSACTION-SUBMISSION-FLOW.md`](./TRANSACTION-SUBMISSION-FLOW.md) | one transfer traced end to end through the two-origin, multi-tenant stack |
| [`PAYMASTER-REQUIREMENTS.md`](./PAYMASTER-REQUIREMENTS.md) | gas sponsorship: what it must do and why the decisions were made |
| [`PAYMASTER-SPECS.md`](./PAYMASTER-SPECS.md) | gas sponsorship: the technical design — contract, service, ledger, watcher |
| [`e2e/README.md`](../e2e/README.md) | the two-tenant demo: its four origins, how portless serves them without root, and how to add or rename one |
| [`packages/connector/README.md`](../packages/connector/README.md) | full SDK API + 0.x → 1.x (embedded) migration |
| [`deploy/contracts/DEMO.md`](../deploy/contracts/DEMO.md) | end-to-end real-chain deploy runbook (any EVM chain) |
| [`README-ROR.md`](../README-ROR.md) | Related Origin Requests (cross-origin passkeys) |

### Prefer a phone for passkeys

For the stock wallet's local Vite server, from the repository root:

```sh
GIANO_PASSKEY_DEVICE_PREFERENCE=prefer-mobile pnpm -F @appliedblockchain/giano-wallet-web dev
```

The Vite server serves this setting in `/config.json`; no tracked config edit is
needed. Keep the wallet origin and RP ID consistent with the registered tenant.
For a container, set the same environment variable on `wallet-web`. Both scalar
and multi-chain config templates support it without rebuilding the frontend.
Unset it or set `browser-default` to roll back.

The browser controls whether a phone or QR chooser appears. Other eligible
passkeys remain usable, and explicit device enrollment keeps its normal chooser.
