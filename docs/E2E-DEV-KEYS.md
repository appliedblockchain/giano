# Development & testing key census — the e2e / example stack

Every private key, account and fixed address the local demo stack uses, in one place.

**None of these is a secret.** Both private keys below are the first two accounts of Foundry's
public, deterministic anvil mnemonic (`test test test … junk`) — they are hard-coded in anvil, in
this repository, and in thousands of others. They exist so that a devnet is reproducible, and their
value is that everyone already knows them.

> ## Never use any key in this document on a network that holds real value
>
> Anything sent to these addresses on a public chain is spendable by anyone. There are bots that
> sweep them within seconds of a balance appearing.

Scope: `deploy/docker-compose.e2e.yml`, `deploy/docker-compose.dev.yml`, `e2e/`, and the dev
tooling in `packages/`. Real deployments are covered under [Where real keys live](#where-real-keys-live).

---

## 1. Private keys — the complete set

Only **two** private keys appear anywhere in the dev/test surface.

| # | Address | Private key | Used as |
| --- | --- | --- | --- |
| anvil 0 | `0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266` | `0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80` | contract deployer · paymaster `ROLE_ADMIN` · bundler **executor** · default key for the SDK CLI & demo · platform admin `admin-console` (e2e, local-infra) |
| anvil 1 | `0x70997970C51812dc3A010C7d01b50e0d17dc79C8` | `0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d` | **sponsorship signer** (signs the paymaster's EIP-712 authorisations) |

Verified with `cast wallet address --private-key <key>`.

### Where each is referenced

| Key | File |
| --- | --- |
| anvil 0 | `deploy/docker-compose.e2e.yml` (`BUNDLER_EXECUTOR_PRIVATE_KEYS`, both bundlers) |
| | `deploy/docker-compose.dev.yml` (default for `BUNDLER_EXECUTOR_PRIVATE_KEYS`) |
| | `e2e/devnet/generate-state.mjs:58` (`deployer`) |
| | `packages/contracts/scripts/provision-paymaster.ts:32` (`ANVIL_KEY`) |
| | `packages/paymaster-sdk/cli/connect.ts:24`, `packages/paymaster-sdk/demo/cli.ts:30` |
| | `services/bundler/src/config.ts` (`ANVIL_KEY`, refused outside `GIANO_DEV_MODE`), `services/wallet-api/test/paymaster-chain.test.ts:76` |
| anvil 1 | `deploy/docker-compose.e2e.yml` (`SPONSORSHIP_SIGNER_KEY_REF`) |
| | `e2e/devnet/generate-state.mjs:60`, `e2e/devnet/addresses.json:9` (`sponsorshipSignerKey`) |
| | `packages/wallet-core/test/account.test.ts:15` |

`SPONSORSHIP_SIGNER_KEY_REF` is named "…KEY_REF" because in production it is a *reference* to a key
in a KMS. On the devnet the reference is the raw key itself.

---

## 2. Accounts used by address only

These hold funds or receive them, but their private keys appear **nowhere** in the repository. They
are still anvil defaults, so the keys are recoverable from the public mnemonic — listed here so the
census is complete, not because the stack needs them.

| # | Address | Used as |
| --- | --- | --- |
| anvil 2 | `0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC` | tenant `stock`'s withdrawal address |
| anvil 3 | `0x90F79bf6EB2c4f870365E785982E1f101E93b906` | tenant `byo`'s withdrawal address · platform admin `admin-e2e` (e2e) |

A tenant's withdrawal address is the **only** account that can move that tenant's balance — no
paymaster role can, including all of them at once. On the devnet these are deliberately different
from the deployer so that separation is exercised rather than assumed.

### Platform admins

Who may sign in to paymaster-admin's Platform area is a row in wallet-api's `platform_admins`
table, not a compose variable. The first rows come from the environment map in
`services/wallet-api/src/environments.ts` (selected by `GIANO_ENVIRONMENT`), which the `init`
service writes **only into an empty table** — so a changed map takes effect after `down -v`, and
platform admins added or removed in the console survive a restart.

| Environment (`GIANO_ENVIRONMENT`) | Bootstrap platform admins |
| --- | --- |
| `e2e` (`docker-compose.e2e.yml`) | `admin-e2e` = anvil 3 (signs in from `e2e/tests/platform-admin.spec.ts`, which holds its private key; no paymaster role) · `admin-console` = anvil 0 (the console's injected test wallet; holds every role) · `giovanni` |
| `local-infra` (`docker-compose.infrastructure.yml`) | `admin-console` = anvil 0 · `giovanni` |
| `local-dev`, `local-sepolia` | `giovanni` (these stacks run no console, so no platform route) |

`giovanni` is `0xFebBB1e5b6D66E6281d0d4d4816f76B69365a09d`, a real person's address and not an anvil
account; it is also the bootstrap platform admin of `dev`, `stg` and `prd`. Neither platform admin account is the
sponsorship signer.

---

## 3. Contract addresses — devnet (chain 31337)

Deterministic: baked into `e2e/devnet/state.json` and mirrored in `e2e/devnet/addresses.json`.
They are the canonical CREATE3 addresses for the **placeholder** canonical deployer
(`packages/contracts/deploy/config.ts`), so they change once the real deployer is set and the devnet
state is regenerated.

| Contract | Address |
| --- | --- |
| EntryPoint v0.9 (canonical, all chains) | `0x433709009B8330FDa32311DF1C2AFA402eD8D009` |
| `GianoSmartWalletFactory` | `0x9c01925D07527A7920031196396A9c37421715A2` |
| `GianoSmartWallet` implementation | `0x44EF48A4BEaD5571B3B13b81400EA7930e5810D6` |
| **`GianoPaymaster` (proxy)** | `0x4Bf0c2F63C4fA20D88B8126298fFFC64710Ece96` |
| `GianoPaymaster` implementation | `0x326549c3600BFA31CB44213Df0576AE79E70E4aC` |
| `PermissivePaymaster` (test only) | `0xE1deC1e97c1e4F4de427AFB0a5Fdbf26D3b1CcF1` |
| Test ERC-20 | `0xDfA831C33beC58fBB52e5309bdD773deb24CB6C7` |

The **proxy** address is what tenants fund and what paymaster-admin and `USEROP_ALLOWED_PAYMASTERS`
point at. The implementation address changes on every upgrade; the proxy must not.

The factory, implementation and paymaster proxy sit at the local class's deterministic addresses
(CREATE3 of the fixed local deployer `0x…dEaD`), the same on both devnet chains. Public chains use their
own class's deployer, so their addresses differ (`getGianoDeployment(chainId)`). The baked paymaster
is upgraded through UUPS and keeps its proxy address; its current implementation is recorded in
`e2e/devnet/addresses.json`. To run unreleased paymaster code on the devnet, use
`devnet:upgrade:paymaster:all`: it deploys the working tree's build (`--release dev`, local chains only)
as an upgrade target and points the baked proxy at it without replacing its funding address, on both
devnet chains (each has its own state file).

### Well-known addresses the stack probes

| Address | What |
| --- | --- |
| `0xba5Ed099633D3B313e4D5F7bdc1305d3c28ba5Ed` | CreateX — every canonical Giano contract is deployed through it (CREATE3) |
| `0x4e59b44847b379578588920ca78fbf26c0b4956c` | Arachnid deterministic-deployment (CREATE2) factory — deploys the P-256 verifier |
| `0x0000000000000000000000000000000000000100` | RIP-7212 P-256 precompile (if the chain has one) |
| `0xc2b78104907F722DABAc4C69f826a522B2754De4` | daimo p256-verifier — the in-contract fallback |
| `0x000000000000000000000000000000000000dEaD` | burn address; the sample dApp's *deliberately* unlisted contract, used to demonstrate a sponsorship refusal |

---

## 4. Paymaster role holders (devnet)

On the devnet every role is held by **anvil 0**. This is a development convenience and collapses the
separation the contract exists to enforce — `provision-paymaster.ts` says so loudly when you pass
`--grant-all-to`.

| Role | Devnet holder | Production |
| --- | --- | --- |
| `ROLE_ADMIN`, `UPGRADER_ROLE`, `FEE_ADMIN_ROLE`, `WITHDRAW_ADDRESS_ADMIN_ROLE` | anvil 0 | the GianoTimelock alone (G9) |
| `SIGNER_ADMIN_ROLE`, `FEE_COLLECTOR_ROLE`, `STAKE_ADMIN_ROLE`, `TENANT_ADMIN_ROLE`, `PARAM_ADMIN_ROLE`, `PAUSER_ROLE` | anvil 0 | separate holders, immediate |
| `DEFAULT_ADMIN_ROLE` | **nobody — by design** | nobody |

The devnet has no timelock: a suite that had to wait out a delay to change a fee would be
untestable. `giano-doctor chain` reports the timelocked roles on a key there as info, not a failure;
docs/PAYMASTER-TIMELOCK-RUNBOOK.md covers the production topology.

`DEFAULT_ADMIN_ROLE` being empty is asserted by the contract tests, by `giano-doctor`, and by the
paymaster-admin's Health check. A holder would be a superuser by another name.

---

## 5. Tenants (devnet)

| Slug | Tenant id (UUID) | Withdrawal address | Funded |
| --- | --- | --- | --- |
| `stock` | `11111111-1111-4111-8111-111111111111` | anvil 2 · `0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC` | 50 ETH |
| `byo` | `22222222-2222-4222-8222-222222222222` | anvil 3 · `0x90F79bf6EB2c4f870365E785982E1f101E93b906` | 50 ETH |

The UUID *is* the on-chain id: it is stored as `bytes16`, so `11111111-1111-4111-8111-111111111111`
is `0x11111111111141118111111111111111` on-chain. There is no second identifier to keep in step.

---

## 6. Non-key credentials

Not private keys, but they authenticate and belong in a census.

| Credential | Value | Scope |
| --- | --- | --- |
| `stock` admin API key | `e2e-admin-key-stock` | wallet-api `/v1/admin/*` for tenant `stock` |
| `byo` admin API key | `e2e-admin-key-byo00` | same, tenant `byo` |
| dev-stack admin key | `dev-admin-key-local` | `deploy/docker-compose.dev.yml` single dev tenant |
| Postgres | user `giano`, db `giano` | container-local only, not published beyond `5432` |

Passkeys are **not** in this list: the e2e tests create them at runtime with Chrome's CDP virtual
authenticator, so no credential is ever stored in the repository. There is no passkey to leak.

---

## 7. Origins and ports

| Origin | Port | Served by |
| --- | --- | --- |
| http://app.localhost | 4400 | sample dApp / dApp fixture |
| http://app-byo.localhost | 4401 | same fixture, tenant `byo` |
| http://wallet.localhost | 8081 | `wallet-web` container |
| http://wallet-byo.localhost | 8082 | BYO wallet fixture |
| http://paymaster.localhost | 8083 | paymaster-admin |
| http://api.localhost | 8080 | `wallet-api` |
| http://rpc.localhost | 8545 | anvil |
| http://bundler.localhost | 4337 | giano-bundler |

`e2e/origins.mjs` is the single source of truth. `wallet.localhost` and `wallet-byo.localhost` double
as WebAuthn **RP IDs**, so renaming either means updating `TENANT_FIXTURES` (the `init` service) to match.

---

## Where real keys live

Deliberately **not** in this document, and not in the repository.

- `deploy/contracts/*.local.env` — gitignored operator files selected explicitly by `--env-file`. Hold the real `ROLE_ADMIN_PRIVATE_KEY`, `BUNDLER_EXECUTOR_PRIVATE_KEYS`
  and `ADMIN_API_KEY` for a testnet deployment. **Never commit it, and
  never copy its values into a document — this one included.**
- `deploy/contracts/operator.env.example` — the template. Variable names only, no values. That is the file to
  read to learn what a real deployment needs.
- Production role holders are timelocks and the sponsorship signer lives in a KMS, so there is no
  raw production private key for anyone to write down.

If a key in this document ever appears in a `deploy/.env` for a network with real value, treat that
deployment as compromised from the moment it was funded.

---

## Reproducing this

```sh
# every key/address the compose stacks use
grep -nE "PRIVATE_KEY|0x[a-fA-F0-9]{40}|0x[a-fA-F0-9]{64}" deploy/docker-compose.e2e.yml

# the devnet's deterministic addresses
cat e2e/devnet/addresses.json

# confirm a key derives to the address claimed here
cast wallet address --private-key 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
#   → 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266

# audit a live deployment's roles, signers and tenants
pnpm paymaster roles   --rpc http://rpc.localhost
pnpm paymaster signers --rpc http://rpc.localhost
pnpm paymaster status  --rpc http://rpc.localhost
pnpm paymaster stake show    --rpc http://rpc.localhost
pnpm paymaster treasury show --rpc http://rpc.localhost
```
