---
"@appliedblockchain/giano-wallet-kit": minor
---

`loadWalletConfig({ tenantConfig: true })` also reads wallet-api's `/v1/tenant-config` and prefers its `allowedDappOrigins`, `branding` and `rpId` to the config file's (openspec `tenant-config-endpoint`). wallet-api resolves the tenant by the page's host, so one wallet-web container can serve several tenants, each with its own dApp allowlist. When the host is no tenant (404), the file's values stand. When the request fails in any other way (a network error, more than 5 seconds, another status, a body of another shape), the wallet keeps the file's branding and rpId but accepts no dApp, because the file's list may belong to another tenant of the same container. Without the option, nothing changes. The new `TenantWalletConfig` type names the three values.
