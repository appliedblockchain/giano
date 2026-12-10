---
"@appliedblockchain/giano-wallet-kit": major
---

`loadWalletConfig` reads the tenant's `allowedDappOrigins`, `branding` and `rpId` from wallet-api's `/v1/tenant-config`, and nowhere else (openspec `tenant-config-endpoint`, `remove-file-tenant-config`). wallet-api resolves the tenant by the page's host, so one wallet-web container can serve several tenants, each with its own dApp allowlist. The new `TenantWalletConfig` type names the three values.

**Breaking:** `RawWalletConfig`, the config file format, no longer has `allowedDappOrigins`, `rpId` or `branding`, and `resolveWalletConfig` ignores them in an old file. When the host is no tenant (404), or the request fails (a network error, more than 5 seconds, another status, a body of another shape), the wallet logs a warning and uses the defaults: it accepts no dApp, takes the page's host name as `rpId`, and shows "Giano Wallet". A wallet that builds its `WalletConfig` in code does not change.
