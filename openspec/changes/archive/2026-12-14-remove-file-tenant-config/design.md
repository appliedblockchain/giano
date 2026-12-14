# Design

## Defaults instead of the file

`resolveWalletConfig` still fills the three fields, because `WalletConfig` needs them: no dApp, `defaultRpId` or the page's host name, and the brand name "Giano Wallet". `loadWalletConfig` replaces them with the tenant's values when wallet-api answers 200 with the right shape. In every other case it keeps the defaults:

- **404.** The host is not an active tenant. wallet-api refuses every ceremony on it, so accepting no dApp loses nothing. The loader now logs a warning here too, because the wallet refuses every dApp and the operator needs a reason.
- **Any other failure** (a network error, more than 5 seconds, another status, a body of another shape). As in `tenant-config-endpoint`, with a warning. The only difference is that the brand name and RP ID are now the defaults, not the file's.

The RP ID default is the page's host name. On a tenant host that is the tenant's RP ID, because wallet-api matches a tenant by `rp_id` equal to the host. So the default never names another tenant's RP ID.

## The config file format

`RawWalletConfig` loses the three fields. `resolveWalletConfig` no longer reads them, so an old `/config.json` that still has them loads, and the fields are ignored. This is a breaking change of the published kit's types, so the changeset is major.

`tenant-config-endpoint` added a minor changeset that describes `tenantConfig: true`. Both changes ship in the same release, so this change replaces that changeset with one major changeset that describes the end state. Otherwise the changelog would describe an option that never shipped.

## Tenant fixtures

Local stacks create their tenants from `TENANT_FIXTURES`. Each fixture must hold what the stock wallet's file held, because the fixture is now the only source.

- `docker-compose.e2e.yml`, `docker-compose.infrastructure.yml`, `docker-compose.dev.yml`: the fixtures already hold the same allowlists. The brand name becomes the fixture's `rpName` (wallet-api uses it when `branding.name` is unset). That is the same text in e2e ("Giano E2E"). In the loopback stack it becomes "Giano Local (stock UI)" instead of "Giano Local".
- `docker-compose.chain.yml`: the fixture read its allowlist from `GIANO_ALLOWED_DAPP_ORIGINS`, the same variable wallet-web read. It is renamed `TENANT_ALLOWED_DAPP_ORIGINS`, beside `TENANT_CORS_ORIGINS`, because it no longer reaches wallet-web. `BRAND_NAME` goes; `RP_NAME` names the brand.

## SPA parity fixtures

`scripts/spa-parity` checks that the wallet-web entrypoint renders the expected `/config.json` for each deployment's environment. The env files and the expected output lose the three fields. The goldens are edited by hand, because `capture-golden.mjs` renders from `main`, where the entrypoint still writes them.

## Not in this change

wallet-byo keeps `BYO_ALLOWED_DAPP_ORIGINS`: it builds its `WalletConfig` in code and is a separate tenant's own UI. wallet-api does not change.
