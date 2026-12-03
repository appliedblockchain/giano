# Design

## Path

The route is `/v1/tenant-config`, not under `/.well-known/`. The stock wallet calls it as `/api/v1/tenant-config`, and every wallet-web proxy (the image's nginx template, Helm, the AWS stacks, and any self-hosted proxy that follows them) already sends `/api/*` to wallet-api with the `Host` header. A `/.well-known/` path would need a new proxy location in each of them.

## Resolution by Host

The wallet fetches the route from its own origin, so the browser sends no `Origin` header, and the only value that names the tenant is `Host`. `requireTenantByHost` already does this for `/.well-known/webauthn`: it matches the host name to an active tenant's `rp_id`, and it replaces any tenant the `Origin` hook found. A probe on wallet-api's own host gets a 404 and learns nothing.

## What the route returns

Only what the wallet uses: `rpId`, `allowedDappOrigins` and `branding`. `branding` in the tenant row is free-form JSON, so the route reduces it to the wallet's shape: `name` (a non-empty string, else the tenant's `rpName`) and `logoUrl` (only when it is a string). Nothing else from the row is public.

The answer is `Cache-Control: no-store`, so a change in the console applies on the wallet's next load.

## Fallback

The loader prefers the route's values. The other cases:

- **404.** The host is no tenant, so the config file's values stand. This is the case of a `walletApiUrl` on another host, because wallet-api then sees its own host. A browser cannot make a tenant host answer 404, and on a host that is no tenant wallet-api refuses every ceremony anyway.
- **Any other failure** (a network error, more than 5 seconds, another status, a body of another shape). The loader keeps the file's branding and rpId, but empties the dApp allowlist, and logs a warning. In a shared container the file's list may belong to another tenant, so using it would let that tenant's dApp connect. Without wallet-api the wallet cannot run a ceremony anyway, so refusing dApps costs nothing.

The timeout uses an `AbortController` and `setTimeout`, not `AbortSignal.timeout`, which older Safari versions lack. Without it, every load there would refuse every dApp.

A shared container should still render `[]` as its file list.

An empty list from the route is a valid answer and is used as it is: it refuses every dApp, as an empty file list does.

## Not in this change

wallet-api still does not check the calling dApp's origin on ceremony routes (§16.4, last paragraph). The `Origin` header there is the wallet's origin, so that check needs the dApp origin to reach wallet-api first. It is a separate change.
