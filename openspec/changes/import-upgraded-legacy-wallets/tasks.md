# Tasks

## 1. First-generation Giano contracts (`e2e/devnet/legacy`)

- [x] 1.1 Foundry project in `e2e/devnet/legacy`: `LegacyGianoSmartWallet` (inherits `packages/contracts` `GianoSmartWallet`; overrides `entryPoint()` to v0.7 and drops the UV requirement in `_isValidSignature`), and the example's `Escrow`, `EscrowFactory` and `DemoDollar`, written for this repository; verify `forge build` and a forge test that upgrades a first-generation account to the Next Gen implementation and keeps its owners
- [x] 1.2 `build.mjs`: compiles, adds EntryPoint v0.7 from `@account-abstraction/contracts@0.7.0`, and writes `contracts.json` (ABI, init code, salt, CREATE2 address per contract); verify EntryPoint v0.7's computed address is `0x0000000071727De22E5E9d8BAf0edAc6f37da032`
- [x] 1.3 `deploy.mjs`: dependency-free deployer through the deterministic-deployment proxy, idempotent, failing on an address mismatch; verify against a fresh pinned anvil loaded with `state.json`, twice
- [x] 1.4 `e2e/devnet/legacy/README.md`: what each contract is, how to rebuild and deploy; verify the commands run as written

## 2. wallet-api: import checks

- [x] 2.1 Add `services/wallet-api/src/services/import-check.ts`: the ERC-1967 proxy runtime-code constant, `isGianoProxy`, `implementationOf` (ERC-1967 slot), `factoryImplementation`, `entryPointOf`, each returning `null` when the chain cannot answer; verify with unit tests against anvil
- [x] 2.2 Test that the proxy constant equals the runtime code of an account created by the Next Gen factory AND of one created by the first-generation factory (task 1.1); if they differ, turn the constant into a two-entry allowlist; verify the test passes

## 3. wallet-api: schema and routes

- [x] 3.1 Migration `migrations/0018_wallet_imports.sql` plus the Drizzle schema: the `wallet_imports` table (design decision 2), and `wallet-import` added to the `challenges.kind` enum; verify `pnpm -F @appliedblockchain/giano-wallet-api test` runs the migration on a fresh database
- [x] 3.2 Config: `WALLET_IMPORT_TTL_SECONDS` (default 600, max 1800) and `WALLET_IMPORT_COMPLETE_WINDOW_SECONDS` (default 86400), validated at boot; verify the config tests cover the defaults and the out-of-range refusal
- [x] 3.3 `POST /v1/admin/wallet-imports` (tenant admin key): validates the chain and the return origin (against `allowed_dapp_origins`), runs the open checks, issues the claim code, writes the audit entry; verify tests for each refusal in the spec (`401`, `409` not-deployed / not-giano-proxy / already-bound / user-has-credential, `422`)
- [x] 3.4 `GET /v1/admin/wallet-imports/:id`: status, address, chain, expiry, and x, y and the fingerprint once filled; another tenant's slot answers `404`; verify tests
- [x] 3.5 `POST /v1/wallet-imports/claim` and `/claim/fill` on the wallet origin: the `wallet-import` challenge kind, verification against the tenant's RP ID and origins with UV required, one fill only, rate limited, audited; verify tests for the UV refusal, the double fill, a cross-tenant code (`404`), and that `/v1/webauthn/registration/verify` refuses an import challenge
- [x] 3.6 `POST /v1/admin/wallet-imports/:id/complete`: the completion checks of design decision 3; in one transaction, the user (created if missing), the credential bound to the imported address, the slot `consumed` and the audit entry; `503` when the chain cannot be read; a retry is idempotent; verify tests for `import-not-upgraded`, `import-key-not-owner`, `503`, already-bound in the meantime, and the retry
- [x] 3.7 Expiry: the open TTL and the completable window enforced on claim, fill and complete (`410 import-expired`), plus housekeeping that marks expired slots and audits them; verify tests with a mocked clock
- [x] 3.8 An end-to-end wallet-api test on anvil: deploy a first-generation account (task 1.1), open, claim, fill with a software passkey, run the B2 batch (sent by the legacy account's address owner, so no EntryPoint v0.7 is needed here; the v0.7 path is covered by task 7.1), complete, then authenticate and check that the session's `walletAddress` is the imported address and that the relay accepts an operation whose sender is that address (sponsorship needs the real paymaster and is asserted in task 7.1); verify the test passes
- [x] 3.10 Completion of a filled slot past its window: the chain check authorises it, expiry stops claim and fill only, housekeeping only changes the status; verify tests for completion after the window (before and after the upgrade), a slot that expired unfilled (`410`), and a slot the sweep expired
- [x] 3.11 Registration refuses a user with an open slot, or a filled one inside its window (`409 import-in-progress`), at options and at verify; verify tests for a connect during the move, options issued before the import, and an import that expired unfilled
- [x] 3.12 Where the passkey is stored (PS-1): the fill stores the AAGUID, the device type, the backup flag and the device and browser it was added from on the slot, and completion copies them to the credential, as pending additions do; verify a test
- [x] 3.9 Document the import API in `docs/WALLET-IMPORT-RUNBOOK.md`, marked time-limited (who calls what, in which order, the fingerprint check, the error codes, and how the migration ends), and not in `specs/INTEGRATION.md`; verify the document's request examples match the route schemas

## 4. wallet-web

- [x] 4.1 wallet-web `src/import/wallet-import.ts`: the claim and fill client, the passkey deposit (UV required, key checked against wallet-api's copy), the opener message, and making the import's user the browser's wallet identity; it uses only wallet-core's public exports, so wallet-core and wallet-kit stay unchanged and get no changeset (design decision 9); verify wallet-web's vitest suite
- [x] 4.2 wallet-web `views/Import.tsx` and a route for `?import=<code>`: claim, create the passkey (UV required), fill, show the fingerprint, and post `{x, y, fingerprint}` to `window.opener` addressed to the slot's return origin (the browser drops it for any other opener; the opener's origin cannot be read across origins). The logic is task 4.1's module, unit-tested; wallet-web has no component-test setup, so the view is verified by typecheck, build and the e2e spec (task 7.1)
- [ ] 4.3 On a served chain where the imported wallet has no code, connecting is refused with `GianoAccountOwnerError` before any operation is built (existing behaviour); decide whether wallet-web also shows its own "not available on <chain>" message, and verify in task 7.4
- [x] 4.4 Run `pnpm lint`, plus the typecheck and tests of wallet-api and wallet-web; verify all green

## 5. e2e stack: the `legacy` profile

- [x] 5.1 `deploy/docker-compose.e2e.yml`: `legacy-deployer` (node:24-alpine, `deploy.mjs` against `anvil`) and `alto-legacy` (Alto v1.2.8 by digest, EntryPoint v0.7, anvil accounts 7–9, `127.0.0.1:4380`), both under profile `legacy`; verify the default `up` is unchanged and `--profile legacy` answers `eth_supportedEntryPoints`
- [x] 5.2 Add `http://escrow.localhost` to the stock tenant's `allowedDappOrigins` and `corsOrigins` and to wallet-web's `GIANO_ALLOWED_DAPP_ORIGINS`, and an `escrow` fixture route in `e2e/origins.mjs`; verify the tenant-fixture test and `portless:routes`

## 6. Reference app (`demos/legacy-migration`)

- [x] 6.1 Package in the root workspace (Vite + React-free TypeScript UI, Node server with Vite middleware, `@appliedblockchain/giano-connector` workspace dependency); verify `pnpm install --frozen-lockfile`, typecheck and lint
- [x] 6.2 Backend: store, account registration through the first-generation factory (test ETH, demo dollars), escrow opening as operator plus the tenant allowlist update, the v0.7 bundler proxy to Alto, and the import calls with the admin key kept server-side; verify with a vitest suite against the `legacy` stack
- [x] 6.3 First-generation client: a viem smart account for `LegacyGianoSmartWallet` on EntryPoint v0.7 signed by a browser passkey (RP ID `escrow.localhost`); sign-up, sign-in, send, fund escrow; verify by hand and in task 7.1
- [x] 6.4 Migration: open the import, open the stock wallet's import page, receive and check the key, show the fingerprint, sign the B2 batch, complete; afterwards connect with the connector SDK, release the escrow, send, and open and fund a new escrow (two confirmations), sponsored; verify by hand and in task 7.1. Connecting to the imported address needs the sign-in fix of PR #338, which is not on `main` yet
- [x] 6.5 README: what is real (all of Giano, Alto, the contracts), what the example invents (the marketplace, its backend), how to run it on the e2e stack and by hand with real passkeys; verify the commands run as written

## 7. Migration e2e spec

- [x] 7.1 `e2e/tests/legacy/migration.spec.ts` happy path with virtual authenticators on `escrow.localhost` and `wallet.localhost`: account, send, funded escrow, migration, SDK connect, escrow release, send, and a new escrow funded, all sponsored by the paymaster; verify it passes on the stack with `--profile legacy` (with PR #338's fix, task 6.4)
- [ ] 7.2 Refusals: completing before the upgrade, a v0.7 operation after the upgrade (`AA23`); verify each asserts its error
- [x] 7.3 The UV risk: a presence-only first-generation passkey works on v0.7 and through the B2 batch, then gets `AA24` on v0.9 while the Giano passkey works; verify it passes
- [ ] 7.4 Chain B: connecting the imported wallet on 31338 is refused and no operation is built; verify it passes

## 8. Integration check

- [ ] 8.1 Full e2e suite on a fresh stack, with and without the `legacy` profile; no existing spec regresses
- [ ] 8.2 Repository-wide check that nothing names or derives from any client: no client names, no copied client code or bytecode

## 9. Temporary by construction

- [x] 9.1 Keep the import client out of the published SDK packages: move it into wallet-web (task 4.1), revert wallet-core and wallet-kit, drop their changesets; verify `git diff` shows no import code under `packages/`, and wallet-core's and wallet-kit's tests pass
- [x] 9.2 Write `import-completed` in the binding's transaction with the credential id and the key's x, y and fingerprint; verify a wallet-api test reads the entry back and finds every field
- [x] 9.3 `docs/WALLET-IMPORT-RUNBOOK.md` replaces the integration-guide section (task 3.9); verify `specs/INTEGRATION.md` no longer mentions imports
- [x] 9.4 Draft the removal as its own OpenSpec change, `remove-wallet-import`: what goes, what stays, what to check before deploying; no deadline and no completion criterion; verify `openspec validate --strict`

## Workflow follow-up

- Security review of the import routes, focused on sponsorship of addresses wallet-api did not derive, before merge.
- Archive the change after review, and after the PR's CI is green.
