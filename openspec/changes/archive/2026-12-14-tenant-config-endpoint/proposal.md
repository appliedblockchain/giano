# Proposal

## Why

The stock wallet accepts a dApp only if the dApp's origin is in `allowedDappOrigins`. It reads that list, and its brand name, only from `/config.json`, which wallet-web renders once per container at start (`specs/INFRASTRUCTURE.md` §16.4).

- One wallet-web container that serves several tenant hosts enforces the union of their lists on every host (R9).
- A self-hosted install does not know its dApps when it builds its image, so it renders an empty list, and an empty list refuses every dApp.
- A platform admin already sets each tenant's list in the console, and wallet-api stores it. No route reads it.

## What Changes

- wallet-api: a public `GET /v1/tenant-config`, beside `/.well-known/webauthn`. It resolves the tenant by `Host` with `requireTenantByHost` and returns the tenant's `rpId`, `allowedDappOrigins` and `branding` (`name`, else the RP name; `logoUrl` when set). An unknown or inactive host gets the same 404 as `/.well-known/webauthn`. The answer is `Cache-Control: no-store`.
- wallet-kit: `loadWalletConfig({ tenantConfig: true })` reads `${walletApiUrl}/v1/tenant-config` after the config file and prefers its three values. When the host is no tenant (404), the file's values stand. When the request fails in any other way (a network error, more than 5 seconds, another status, a body of another shape), the wallet keeps the file's branding and rpId but accepts no dApp, because the file's list may belong to another tenant of the same container. Without the option, nothing changes.
- wallet-web: sets `tenantConfig: true`.
- Docs: `GIANO_ALLOWED_DAPP_ORIGINS` becomes optional in `deploy/docker-compose.reference.yml`, and the docs say the tenant row is where the list lives.

## Capabilities

### New Capabilities

- `wallet-tenant-config`: the stock wallet takes its dApp allowlist, brand name and RP ID from the tenant that owns its host.

### Modified Capabilities

None.

## Impact

`services/wallet-api` (one route), `packages/wallet-kit` (`loadWalletConfig`), `services/wallet-web` (`main.tsx`), docs. `@appliedblockchain/giano-wallet-kit` is published, so it gets a changeset. No database schema, contract, dependency or lockfile change.

The wallet-web nginx templates already send `/api/*` to wallet-api with the `Host` header, so no proxy changes.

A deployed stock-UI tenant whose row has an empty `allowed_dapp_origins` refuses every dApp after this change, even if its container's `/config.json` lists some. Before a deployment takes this release, check that each stock-UI tenant row lists its dApps.
