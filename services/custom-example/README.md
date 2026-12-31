# Giano reference dApp

The reference integration of the **thin two-origin Giano SDK**, built with Vite + React + Chakra UI.
Its job is to behave like any client application — published packages only, no privileges — and to
**challenge Giano**: every SDK method is reachable, every failure path is a control, and every outcome
is recorded with its on-chain evidence so an issue is reportable from what is on screen.

The code here is what [`specs/DEVELOPER-GUIDE.md`](../../specs/DEVELOPER-GUIDE.md) §4 and
[`specs/INTEGRATION.md`](../../specs/INTEGRATION.md) §9 describe. A divergence between the two is a
defect in one of them. Requirements and decisions: [`specs/DEMO-REQUIREMENTS.md`](../../specs/DEMO-REQUIREMENTS.md),
[`specs/DEMO-SPECS.md`](../../specs/DEMO-SPECS.md).

## What is on the page

| Card | Exercises | How to make it fail on purpose |
| --- | --- | --- |
| **Preflight** | Load-time checks (one per concern, plus one per chain and default token): wallet origin reachable + CORS, this page's COOP header, RPC `eth_chainId` per chain, default token code, browser storage, connector vs wallet-api version | Point a chain's `rpcUrl` at the other chain's node; serve the page with `Cross-Origin-Opener-Policy: same-origin`; leave the dApp origin out of the tenant's `corsOrigins` |
| **Chain** | Chain selection = provider selection (`createGianoWalletProvider` per chain), `supportedChainIds`, `chainId`, `eth_chainId`, `wallet_switchEthereumChain` / `wallet_addEthereumChain` (4200 expected), provider options `walletApiPath` / `storage` / `sdkVersion` | Add a chain the wallet does not serve (4902); set a served chain whose node is down (4901); set `walletApiPath` to something wrong |
| **Identity** | One passkey, one address on every served chain, asserted from what each provider grants | Connect on two chains served by deployments with different factory addresses — the banner and a `violation` ledger row appear |
| **Transactions** | `eth_sendTransaction` → `waitForUserOperationReceipt`; declared vs actual gas payer from the receipt's `paymaster`; native balance deltas; "keep waiting" on receipt timeout | Declare *paid by this account* with no balance (AA21); call the unlisted contract (refused in the wallet, arrives as 4001 — see G5); declare self-paid on a sponsored chain (payer mismatch flag) |
| **Signing** | `personal_sign`, `eth_sign`, `eth_signTypedData_v4` with editable typed data | Invalid typed-data JSON; reject in the wallet |
| **Raw user operation** | `eth_prepareUserOperation` → `eth_signUserOperation` → `eth_sendSignedUserOperation`, each payload inspectable; `signed_eth_call` | Call `signed_eth_call` without `to`/`data` |
| **ERC-20** | Default token per chain (Giano's test ERC-20, same CREATE3 address everywhere), `mint`, `transfer`, `approve`, EIP-2612 permit signature, token balance deltas | Load a token without `nonces()` and ask for a permit (no popup, clean entry); a chain without a default token |
| **Private token** | Shown only for a chain whose `GIANO_CHAINS` entry names `privateToken`. A balance only the holder can read: a signed `balanceOf` through a read delegate the wallet approves with one `personal_sign` per hour, `mint` and `transfer` (sponsored), and the outsider view: the same balance read unsigned, another address's balance read signed for the wallet, and the latest transfer's bundle transaction read unsigned | An outsider read that returns a balance raises a violation banner and a `violation` ledger row; a counterfactual wallet cannot sign reads ("deploy the wallet first") |
| **Wallet management** | `openWalletManagement()` — the app passes nothing and learns nothing | Any returned data is a violation |
| **Invite a member** | `provider.inviteMember({ label })` — the signed-in admin confirms in the wallet, and the app gets back `{ inviteUrl, expiresAt }` to deliver. The ledger stores the link with its token redacted | A tenant with member invites off (4200 `invites-not-enabled`); an empty or 121-character label (-32602) |
| **Sign-in** | A pretend app login beside the Giano session: switch users on one browser, connect with `loginHint` / `prompt`, check the returned address, then sign out with `disconnect()`, with `provider.signOut()`, or on a timeout | Sign out of the app only, then connect as another user and continue with the previous user's account: the app refuses the address |
| **Adapters** | wagmi `createGianoConnector` (connect, `switchChain` → `UnsupportedChainSwitchError`, send + `waitForUserOperationReceipt`) and RainbowKit `giano()` | `switchChain` succeeding would be the finding |
| **Failure lab** | Popup blocked (call after the gesture expired), unserved chain, disallowed origin (`origin-not-allowed` against the other tenant), user rejection, revoke then `eth_accounts`, invalid address, invalid calldata | These are the failures |
| **Ledger** | Every action with method, params, chain, wallet origin, hashes, receipt, balances, typed error, duration. Persists across reloads (per wallet origin). Capped at 500 entries: past the cap the oldest are evicted and the eviction count is shown. Export JSON copies everything a bug report needs | `Clear` is the only other way out |
| **Events** | `connect`, `accountsChanged`, `chainChanged`, `disconnect` as the provider emitted them | |

Under the header: the **preflight verdict** in one line, and a **jump bar** to every card. A 4900
`disconnect` raises a reconnect prompt in the header.

## Screenshots

| Home | Setup checks and chain | Transactions |
| --- | --- | --- |
| ![Home](docs/screenshots/01-home.png) | ![Setup](docs/screenshots/02-setup.png) | ![Transactions](docs/screenshots/03-transactions.png) |

| Tokens | One address on every chain | Failure lab | Ledger |
| --- | --- | --- | --- |
| ![Tokens](docs/screenshots/04-tokens.png) | ![Identity](docs/screenshots/05-wallet-identity.png) | ![Failure lab](docs/screenshots/06-failure-lab.png) | ![Ledger](docs/screenshots/07-ledger.png) |

## Run it

The wallet stack must be running. Bring up the E2E stack (two tenants, two chains, wallet origins,
wallet-api, bundlers, devnets), register the names, then start the dApp on its **own** names:

```sh
# from the repo root — see specs/DEVELOPER-GUIDE.md §3
docker compose --profile portless -f deploy/docker-compose.e2e.yml up --build
pnpm -F @appliedblockchain/giano-e2e portless:up

pnpm demo:stock   # http://demo.localhost      wallet http://wallet.localhost
pnpm demo:byo     # http://demo-byo.localhost  wallet http://wallet-byo.localhost (needs `pnpm -F @appliedblockchain/giano-e2e wallet-byo`)
```

To try a connector change before it is released, run the demo on this repository's connector:
`pnpm demo:workspace` (tenant stock). It builds the connector and starts the dev server on it; the
installed package and `pnpm build` are not affected.

`demo.localhost` / `demo-byo.localhost` are distinct from the Playwright fixture's `app.localhost` /
`app-byo.localhost` on purpose: the two used to share ports and the suite would silently adopt this
app instead of the fixture. Both sets of origins are allow-listed by the E2E stack.

`.env.development` holds the defaults for the local stack; override in `.env.local` (git-ignored). Both use the **same `GIANO_*` names as the container**.

## Configuration (the container contract)

One image serves every deployment and both tenant shapes. `docker/entrypoint.sh` renders
`/config.js` at container start from the environment — nothing is baked in at build time, and the
post-build scan fails the build if a `VITE_*` value, `navigator.credentials` or hand-written CSS
reaches `dist/`.

| Variable | Required | Meaning |
| --- | --- | --- |
| `GIANO_WALLET_URL` | yes | The **tenant's** wallet origin. Each dApp is pinned to exactly one. |
| `GIANO_CHAINS` | yes | JSON array of `{ chainId, name, rpcUrl, explorerUrl?, defaultToken?, privateToken? }`. `rpcUrl` is browser-facing: a public endpoint, or `/rpc/<chainId>` (below). `privateToken` is Giano's private test token on that chain; set it only where the RPC enforces private reads (Silent Data), and the private token card appears for that chain. |
| `GIANO_RPC_UPSTREAM_<chainId>` | no | Keyed provider URL for that chain, proxied same-origin at `/rpc/<chainId>`; the key never reaches the browser or the CSP header. The proxy accepts `POST` only (anything else is 403) and bodies up to 16 KiB (413 above). |
| `GIANO_RPC_PROXY_RATE` | no | Request budget shared by every `/rpc/<chainId>` proxy and every client together, as `20r/s` (the default) or `600r/m`. Bursts of two seconds of the rate, at least 30 requests, pass undelayed; beyond that the proxy answers 429. It protects the provider's quota: the page is public. Any other form stops the container at start. |
| `GIANO_OTHER_WALLET_URL` | no | A wallet origin that does **not** allow-list this dApp — enables the failure lab's disallowed-origin control. |
| `GIANO_APP_LABEL` | no | Free-text tag beside the title, to tell two instances apart. |
| `GIANO_CSP_CONNECT_SRC` | no | Override of the CSP `connect-src` list the entrypoint composes (every RPC origin + the wallet origins). |

**Deprecated for one release**, converted to `GIANO_CHAINS` with a log line and refused alongside
it: `GIANO_CHAIN_ID`, `GIANO_CHAIN_NAME`, `GIANO_RPC_URL`, `GIANO_CHAIN_B_ID`, `GIANO_CHAIN_B_NAME`,
`GIANO_RPC_B_URL`, `GIANO_TEST_ERC20`, `GIANO_RPC_UPSTREAM`.

The browser validates the rendered configuration (`src/config.ts`) and renders a configuration-error
screen naming the invalid fields instead of constructing any provider.

Three things the wallet stack must know about this origin, or the demo will tell you it does not:
the dApp origin in the tenant's `allowedDappOrigins` (else `origin-not-allowed`), in its `corsOrigins`
(else receipts cannot be read — the preflight's first row), and **no** `Cross-Origin-Opener-Policy:
same-origin` on this page (else the popup handshake times out — the preflight's second row).

## Rules this code lives by

- **Published surface only.** Imports of `@appliedblockchain/*` other than the connector, and any
  relative import leaving `src/`, fail lint (`eslint.config.js`). The connector is the **published**
  release from GitHub Packages, pinned exactly (see `package.json`), not the workspace copy — this app shows
  what an integrator actually installs. Bump the pin after each release; a connector change on `main`
  reaches this app only once it is published (the `e2e/dapp` fixture keeps covering the workspace
  copy). To keep that true the app is **its own pnpm workspace** (`pnpm-workspace.yaml`,
  `pnpm-lock.yaml`, `.npmrc` here), excluded from the repo's: install it with
  `pnpm -C services/custom-example install`, with a `read:packages` token in `~/.npmrc`.
  `minimumReleaseAge` here is 10080 (ABIP-6, 7 days), but our own `@appliedblockchain/*` scope is
  excluded, a recorded deviation (`docs/abip-compliance.md`), so the pin can follow a release
  straight away.
- **No custom CSS.** No stylesheets, no `css` prop, no `style` attribute — Chakra components and the
  tokens in `src/theme.ts` (the only place brand appears). Lint-enforced; RainbowKit's own stylesheet
  is the one allowed import.
- **Every action goes through `runAction`** (`src/lib/run.ts`): the ledger is the record; there are
  no toasts.

## Private reads (Silent Data chains)

On a Silent Data chain the RPC answers a private read only when the request is signed for the
account that may see it. `src/lib/signed-reads.ts` does that for a Giano wallet, with viem only:

1. On the first signed read it creates an ephemeral key in memory and a ticket
   `{ expires, ephemeralAddress }` that expires in 1 hour.
2. The wallet approves the ticket with one `personal_sign` (one passkey prompt). The message is
   `keccak256(chainId + JSON.stringify(ticket))`, passed as `0x` hex, so the wallet signs those 32
   bytes.
3. The ephemeral key signs each read. The RPC checks the approval against the wallet's code
   (ERC-1271) and runs the call with `from` set to the wallet. A wallet that is not deployed yet
   cannot sign reads, so the card asks for a mint first, which deploys it.

A read close to the expiry asks the wallet for a new approval, and the ledger records it as a
renewal. The integration snippet is in `specs/INTEGRATION.md` §9, "Private reads on a Silent Data
chain".

## Reading and exporting the ledger

Click a row to expand it. **Export JSON** copies the whole ledger plus the runtime configuration,
the connector version and the user agent — attach that to a bug report. Entries survive reloads
(browser storage, keyed by wallet origin); entries still pending when the page unloads are marked
`timed out`.

## Known Giano gaps this demo can only surface, not fix

- A sponsorship refusal in the wallet reaches the dApp as a bare `4001`, indistinguishable from a
  user rejection; the demo annotates the entry and points at the wallet console (G5).
- There is no dApp-side way to request an unsponsored operation on a chain the wallet sponsors; the
  demo declares the expected payer and attributes the actual one from the receipt (G1).
- The tenant's dApp allow-list is not discoverable before connecting; the failure lab provokes the
  refusal instead (G6).
- wagmi's default mount-time reconnect makes the Giano connector issue a second `eth_requestAccounts`,
  which blocks every other request; the Adapters card sets `reconnectOnMount={false}` (G7).
