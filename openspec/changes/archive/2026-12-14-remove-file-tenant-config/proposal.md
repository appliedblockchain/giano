# Proposal

## Why

After `tenant-config-endpoint`, the stock wallet reads its dApp allowlist, brand name and RP ID from wallet-api's `/v1/tenant-config`. It still reads the same three fields from `/config.json`, and it uses the file's values when wallet-api answers 404.

- A 404 means the host is not an active tenant. wallet-api then refuses every passkey ceremony on that host, so the file's allowlist only lets a dApp open a wallet that cannot work.
- The file's values are rendered per container from `GIANO_ALLOWED_DAPP_ORIGINS`, `GIANO_RP_ID` and `GIANO_BRAND_NAME`. Every deployment file still sets them, so an operator can believe they still decide the allowlist. They do not, on any tenant host.
- The fallback keeps the R9 caveat (one shared container, one list for every tenant) alive in the docs.

No client uses `@appliedblockchain/giano-wallet-kit` outside this repository, so a breaking change to its config file format costs nothing outside it.

## What Changes

- **BREAKING** wallet-kit: `RawWalletConfig` (the config file format) loses `allowedDappOrigins`, `rpId` and `branding`. `loadWalletConfig` always reads `${walletApiUrl}/v1/tenant-config` and loses the `tenantConfig` option. When the host is not a tenant (404), or the request fails, the wallet uses the defaults: no dApp, the page's host name as RP ID, and the brand name "Giano Wallet". `WalletConfig` keeps the three fields, so a wallet that builds its config in code (wallet-byo) does not change.
- wallet-web: the three fields leave both config templates, `public/config.json` and the entrypoint. `main.tsx` stops passing `tenantConfig`.
- Deployment files: `GIANO_ALLOWED_DAPP_ORIGINS`, `GIANO_RP_ID` and `GIANO_BRAND_NAME` leave every compose file, the Helm chart, Terraform, the example env files, the rehearsal script and the SPA parity fixtures. In `deploy/docker-compose.chain.yml` the tenant fixture's allowlist moves from `GIANO_ALLOWED_DAPP_ORIGINS` to `TENANT_ALLOWED_DAPP_ORIGINS`, beside `TENANT_CORS_ORIGINS`.
- Docs: the R9 caveat and the "share a container with one tenant only" rule go. The tenant row is the only source of the three values.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `wallet-tenant-config`: the stock wallet takes its dApp allowlist, brand name and RP ID only from wallet-api.

## Impact

`packages/wallet-kit` (`loadWalletConfig`, `RawWalletConfig`; a major changeset), `services/wallet-web`, `deploy/`, `infra/iac/`, `packages/contracts/scripts/rehearse.ts`, `scripts/spa-parity/`, docs. wallet-api, wallet-byo and the rest of `/config.json` do not change. No database schema, contract, dependency or lockfile change.

A deployed stock wallet whose tenant row has the wrong allowlist or brand name shows it after this change, because no file value remains. Before a deployment takes this release, check each stock-UI tenant row in the console. On dev, that is the `example` tenant.

This change must merge before the next "version packages" release (#390), so the wallet-kit major version ships once, together with `tenant-config-endpoint`.
