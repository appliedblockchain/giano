# Proposal

## Why

Wallet imports (change `import-upgraded-legacy-wallets`) exist for one client's migration from first-generation Giano to Next Gen. When admins and engineers judge that migration done, the capability has no further purpose, and every route that can bind an address wallet-api did not derive is attack surface to remove. There is no deadline and no automatic check that the migration is done: this change is applied, and deployed, when people decide to.

## What Changes

- **BREAKING (for the one client still importing):** wallet-api no longer serves `/v1/admin/wallet-imports` or `/v1/wallet-imports/claim[/fill]`. The routes answer `404`, like any unknown route.
- **wallet-api removes** the import routes, the chain checks used only by imports, the hourly expiry of import slots, and the `WALLET_IMPORT_*` settings. A migration deletes the `wallet-import` challenges, restores the challenge-kind constraint without it, and drops `wallet_imports`.
- **wallet-web removes** the import page (`/?import=`) and its client. `/?import=<code>` loads the ordinary wallet page.
- **Local stacks and examples:** the e2e `legacy` profile (the deployer and Alto), `e2e/devnet/legacy`, `demos/legacy-migration` and its e2e spec go, with `http://escrow.localhost` in the stock tenant's fixture and wallet-web's allowed dApp origins.
- **Docs:** `docs/WALLET-IMPORT-RUNBOOK.md` goes.
- **What stays:**
  - Credentials bound to imported addresses: they are ordinary credentials, and their users keep signing in and transacting.
  - The wallet-management audit entries of every import, the lasting record of who imported which address with which key.
- **Before deploying**, engineers look for slots still `open` or `filled` (runbook §4) and complete them or let them expire. The deployment itself is the only switch.

## Capabilities

### New Capabilities
- `imported-wallets`: what remains of wallet imports once they are gone. Wallets bound to an imported address keep working, act only on the chain they are deployed on, and keep their audit record.

### Modified Capabilities
- `wallet-import`: removed entirely; its lasting behaviour moves to `imported-wallets`.
- `legacy-giano-devnet`: removed entirely.
- `legacy-migration-example`: removed entirely.

These three capabilities reach the main specs when `import-upgraded-legacy-wallets` is archived. This change is archived after it.

## Impact

- **wallet-api:** `routes/wallet-imports.ts`, `services/import-check.ts`, the import parts of `services/housekeeping.ts`, `index.ts`, `app.ts`, `config.ts`, `services/challenges.ts` and `db/schema.ts`; a new migration; the regenerated OpenAPI document; the import tests.
- **wallet-web:** `src/import/`, `views/Import.tsx`, the `?import=` branch of `App.tsx`, the import test. vitest and the direct wallet-core dependency go too if nothing else uses them, as a separate manifest-and-lockfile commit.
- **e2e and deploy:** `deploy/docker-compose.e2e.yml` (`legacy-deployer`, `alto-legacy`, the escrow origin), `e2e/origins.mjs`, `e2e/playwright.config.ts` (the `legacy` project), `e2e/package.json` (`test:legacy`), `e2e/tests/legacy/`, `e2e/devnet/legacy/`.
- **Workspace:** `demos/legacy-migration`, the `demos/*` workspace entry if nothing else is there, the root `demo:legacy` script, and the lockfile importer block.
- **Published SDKs:** none. The import was never part of them.
- **Data:** imported credentials and their audit entries are untouched. Unfinished import slots are deleted.
