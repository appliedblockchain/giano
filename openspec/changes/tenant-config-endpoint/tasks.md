# Tasks

## 1. wallet-api

- [x] 1.1 `GET /v1/tenant-config` in `src/routes/well-known.ts`, behind `requireTenantByHost`, with `Cache-Control: no-store`.
- [x] 1.2 Tests (`test/tenant-config.test.ts`): the owning tenant's values; the RP name when branding has no name; the Host wins over another tenant's Origin; a console change on the next request; 404 for an unknown host and for a suspended tenant.

## 2. wallet-kit and wallet-web

- [x] 2.1 `loadWalletConfig({ tenantConfig: true })`, the 5-second timeout, the shape check, the file's values on a 404, and no dApp on any other failure. Export `TenantWalletConfig`.
- [x] 2.2 Tests (`test/config.test.ts`): the tenant values win; an empty tenant list is kept; the file's values after a 404; no dApp after a network error, a 500, two bad bodies and the timeout; no request without the option.
- [x] 2.3 wallet-web calls `loadWalletConfig` with `tenantConfig: true`. Its dev server proxies `/api` and `/.well-known/webauthn` with the page's `Host`, as nginx does.
- [x] 2.4 Changeset for `@appliedblockchain/giano-wallet-kit`.

## 3. Docs

- [x] 3.1 `specs/DEVELOPER-GUIDE.md`, `specs/INTEGRATION.md`, `specs/WALLET-SDK-SPECS.md`, `specs/ARCHITECTURE.md`, `specs/INFRASTRUCTURE.md` §16.4, `deploy/docker-compose.reference.yml`.

## 4. Verification

- [x] 4.1 `pnpm lint`; wallet-api, wallet-kit and wallet-web tests and type checks.
- [x] 4.2 `openspec validate tenant-config-endpoint --strict`.
