# Tasks

Apply this change only when admins and engineers, with the client, have judged the migration done. `import-upgraded-legacy-wallets` must be archived first, so that the capabilities this change removes exist in the main specs.

## 1. Before the release (manual)

- [ ] 1.1 With the client: agree what happens to users who did not move, and that their backend stops calling the import routes. In each environment's database, list the slots still `open` or `filled` (`SELECT id, tenant_id, external_id, wallet_address, chain_id, status, filled_at FROM wallet_imports WHERE status IN ('open', 'filled')`). For each `filled` slot, check on chain whether its key is already an owner. If it is, complete the import first; otherwise let it expire. Record the outcome in the PR description; verify the query returns no row the team has not decided on

## 2. wallet-api

- [ ] 2.1 Delete `src/routes/wallet-imports.ts` and its registration in `src/app.ts`, `src/services/import-check.ts`, `src/services/import-in-progress.ts` and its two checks in `src/routes/webauthn.ts`, `expireWalletImports` and its schedule in `src/index.ts`, and the `WALLET_IMPORT_*` settings in `src/config.ts`; verify typecheck, and that no source file mentions `wallet-import` or `walletImport` except the audit-log readers, if any
- [ ] 2.2 Remove `wallet-import` from the challenge kinds in `src/services/challenges.ts` and from `src/db/schema.ts`, and drop the `walletImports` table definition; verify typecheck
- [ ] 2.3 Add the next migration in `migrations/`: delete challenges of kind `wallet-import`, recreate `challenges_kind_check` with `registration`, `authentication` and `pending-addition`, drop `wallet_imports`. Leave `0018_wallet_imports.sql` in place; verify that a fresh database migrates from zero, and that a database holding a consumed import, its credential and its audit entries keeps the credential and the entries after the migration
- [ ] 2.4 Delete `test/wallet-import.test.ts` and `test/wallet-import-chain.test.ts`, and the import parts of `test/setup.ts`. Add a test that a credential bound to an address it was not derived from signs in, gets a session scoped to that address, and has its operation accepted by the relay (`imported-wallets`); verify the wallet-api suite passes
- [ ] 2.5 Regenerate the OpenAPI document; verify it has no `wallet-imports` path and the OpenAPI check passes

## 3. wallet-web

- [ ] 3.1 Delete `src/import/`, `src/views/Import.tsx` and the `?import=` branch of `src/App.tsx`, and `test/wallet-import.test.ts`; verify typecheck and build, and that `/?import=ABCD1234` loads the ordinary wallet page
- [ ] 3.2 If nothing else in wallet-web uses them, drop the `test` script, the `vitest` dev dependency and the direct `@appliedblockchain/giano-wallet-core` dependency, in a commit of their own with the lockfile change (the wallet-web importer block only); verify `pnpm install --frozen-lockfile`

## 4. Local stacks, e2e and examples

- [ ] 4.1 `deploy/docker-compose.e2e.yml`: remove `legacy-deployer`, `alto-legacy` and the `legacy` profile, and `http://escrow.localhost` from the stock tenant's `allowedDappOrigins` and `corsOrigins` and from wallet-web's `GIANO_ALLOWED_DAPP_ORIGINS`; verify the stack starts and the tenant-fixture test passes
- [ ] 4.2 `e2e`: remove the `escrow` and `bundler-v07` routes from `origins.mjs` and the escrow entry in `DAPP_ORIGINS`, the `legacy` project and web server from `playwright.config.ts`, the `test:legacy` script, `tests/legacy/` and `devnet/legacy/`; verify `portless:routes` and the full e2e suite
- [ ] 4.3 Delete `demos/legacy-migration`, the root `demo:legacy` script, and the `demos/*` workspace entry if the folder is then empty; the lockfile change goes in its own commit with the manifests; verify `pnpm install --frozen-lockfile` and `pnpm lint`

## 5. Docs and specs

- [ ] 5.1 Delete `docs/WALLET-IMPORT-RUNBOOK.md`; verify `git grep -n -i "wallet import\|wallet-import\|WALLET_IMPORT"` finds only the migrations, the audit-log mentions in `imported-wallets`, and archived OpenSpec changes
- [ ] 5.2 Run `openspec validate remove-wallet-import --strict`, then archive after the release; verify `openspec/specs` has `imported-wallets` and no longer has `wallet-import`, `legacy-giano-devnet` or `legacy-migration-example`

## 6. Release

- [ ] 6.1 Deploy wallet-api and wallet-web in the same release (wallet-api first if they go separately); verify on each environment that the import routes answer `404`, and that a user whose import completed signs in and sends a sponsored operation
