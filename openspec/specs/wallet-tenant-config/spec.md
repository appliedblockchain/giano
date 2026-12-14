# wallet-tenant-config Specification

## Purpose
Defines how wallet-api serves each tenant's wallet settings (dApp allowlist, branding, RP ID) by `Host` at `/v1/tenant-config`, and how the stock wallet loads them.

## Requirements

### Requirement: wallet-api serves each tenant's wallet settings by Host
wallet-api SHALL serve a public `GET /v1/tenant-config`. It SHALL resolve the tenant from the `Host` header as `/.well-known/webauthn` does, and SHALL ignore any tenant that the `Origin` header names. A host that is not an active tenant's RP ID SHALL get a 404 with the same body as `/.well-known/webauthn`. The answer SHALL carry `Cache-Control: no-store`.

#### Scenario: The tenant that owns the host
- **WHEN** a client requests `/v1/tenant-config` with the host of tenant A's wallet
- **THEN** wallet-api answers 200 with tenant A's RP ID, dApp allowlist and brand name, and `Cache-Control: no-store`

#### Scenario: Another tenant's Origin
- **WHEN** the request carries tenant B's host and tenant A's wallet origin
- **THEN** wallet-api answers with tenant B's values

#### Scenario: An unknown or suspended host
- **WHEN** the host matches no tenant, or matches a suspended tenant
- **THEN** wallet-api answers 404 and names no tenant

#### Scenario: A console change
- **WHEN** a platform admin changes the tenant's dApp allowlist
- **THEN** the next request returns the new list, with no restart

### Requirement: The tenant config holds only the wallet's settings
`/v1/tenant-config` SHALL return the tenant's `rpId`, `allowedDappOrigins` and `branding`, and nothing else from the tenant row. `branding.name` SHALL be the tenant's branding name, else its RP name. `branding.logoUrl` SHALL appear only when the tenant's branding has one.

#### Scenario: Branding without a name
- **WHEN** the tenant's branding is `{}`
- **THEN** `branding` is `{ "name": <the tenant's RP name> }`

### Requirement: The stock wallet prefers the tenant's settings
The stock wallet SHALL load `/config.json`, then `${walletApiUrl}/v1/tenant-config`, and SHALL take its `allowedDappOrigins`, `branding` and `rpId` only from wallet-api. The config file SHALL NOT set them. When wallet-api answers 404, the request fails in any other way, takes more than 5 seconds, or answers a body without that shape, the wallet SHALL accept no dApp, SHALL use the page's host name as RP ID and "Giano Wallet" as brand name, and SHALL log a warning. An empty tenant allowlist SHALL be used as it is.

#### Scenario: A tenant host
- **WHEN** the wallet loads on a tenant's host and wallet-api answers
- **THEN** the wallet accepts only the dApp origins in that tenant's allowlist, and shows that tenant's brand name

#### Scenario: A host that is no tenant
- **WHEN** wallet-api answers `/v1/tenant-config` with 404
- **THEN** the wallet accepts no dApp, uses the page's host name as RP ID and "Giano Wallet" as brand name, and logs a warning

#### Scenario: wallet-api does not answer
- **WHEN** the request to `/v1/tenant-config` fails or times out
- **THEN** the wallet accepts no dApp, uses the page's host name as RP ID and "Giano Wallet" as brand name, and logs a warning

#### Scenario: Another wallet built on the kit
- **WHEN** a wallet calls `loadWalletConfig`
- **THEN** the kit reads the tenant's settings from `${walletApiUrl}/v1/tenant-config`; a wallet that builds its `WalletConfig` in code makes no request

#### Scenario: An old config file
- **WHEN** `/config.json` still sets `allowedDappOrigins`, `rpId` or `branding`
- **THEN** the wallet ignores them

### Requirement: No deployment sets the tenant's wallet settings
No deployment file of the stock wallet SHALL set `GIANO_ALLOWED_DAPP_ORIGINS`, `GIANO_RP_ID` or `GIANO_BRAND_NAME`, and the wallet-web entrypoint SHALL NOT read them. Each local stack's tenant fixtures SHALL hold the dApp allowlist its stock wallet needs.

#### Scenario: A wallet-web container starts
- **WHEN** the entrypoint renders `/config.json`
- **THEN** the file has no `allowedDappOrigins`, `rpId` or `branding`

#### Scenario: The e2e stack
- **WHEN** the e2e stack starts
- **THEN** the stock tenant's fixture lists the e2e dApp origins, and the stock wallet accepts them
