# Design

## Context

`import-upgraded-legacy-wallets` added wallet imports as a temporary capability, built so that removing it is a deletion (its design decision 9):
- **No published SDK surface.** The import client lives in `services/wallet-web/src/import`. wallet-core, wallet-kit and the connector have no import API.
- **One table and one challenge kind.** `wallet_imports` (migration `0016_wallet_imports.sql`), and `wallet-import` in `challenges.kind`, which is a check constraint (`challenges_kind_check`), not a Postgres enum.
- **The audit log is the lasting record.** `import-completed` is written in the binding's transaction, with the address, the user, the chain, the credential and the key's fingerprint.
- **Imported credentials are ordinary `credentials` rows.** Sign-in, sessions, the relay and sponsorship read `credentials.wallet_address` and never ask how it got there.
- **The opt-in pieces are isolated:** the compose `legacy` profile, `e2e/devnet/legacy`, `demos/legacy-migration`, `e2e/tests/legacy`, and one extra origin in the stock tenant's fixture.

The removal ships as a normal release of the Giano services. Admins and engineers decide when, with the client; this change sets no date and checks no completion condition.

## Goals / Non-Goals

**Goals:**
- After the release, nothing can bind an address wallet-api did not derive.
- Every user whose import completed keeps signing in and transacting, with no migration of their data.
- Every import's audit entries survive, unchanged.
- The default local stack and every remaining e2e spec are unaffected.

**Non-Goals:**
- **A completion check, a deadline or a switch.** The release is the switch.
- **Converting imported credentials** into derived ones. Their address is not derivable from their key, and nothing needs it to be.
- **Moving users who never imported.** Their first-generation wallets stay on the client's stack.

## Decisions

### 1. Removal is a release, after a manual check
Engineers run the checks in `docs/WALLET-IMPORT-RUNBOOK.md` §4 before the release: agree with the client what happens to users who did not move, and look for slots still `open` or `filled`. The runbook is deleted by this change, so the checks are repeated in tasks.md (task 1.1), which engineers run before merging.
- Alternative considered: an automated gate (refuse to migrate while slots are `filled`). It would make the release depend on client behaviour. A slot the client never completes would block every deployment, and the people deciding already have the query.

### 2. A new migration; `0016` stays
The migration runner applies the files in `services/wallet-api/migrations` in order, so an applied migration is never deleted. A new migration, numbered after the last one at the time:
1. deletes the challenges of kind `wallet-import`;
2. recreates `challenges_kind_check` with `registration`, `authentication` and `pending-addition` only;
3. drops `wallet_imports` and its indexes.

`wallet_imports` references `credentials` (`bound_credential_id`), and nothing references `wallet_imports`, so the drop removes no credential. The wallet-management log keeps the slot id in `detail.walletImportId` as plain JSON, with no foreign key.

### 3. The routes disappear rather than answer a dedicated error
`/v1/admin/wallet-imports*` and `/v1/wallet-imports/*` are unregistered, so they answer `404` like any unknown route. Only one tenant's backend ever called them, and its integration is retired with the migration. A `410 Gone` would keep code alive for a caller that no longer exists.

### 4. wallet-web: `/?import=` falls through to the ordinary page
The `?import=` branch of `App.tsx` and its view are deleted. A stale link then loads the wallet page as if opened directly, which has no request to serve and shows nothing harmful. The `adoptWalletIdentity` step goes with the client. Browsers that ran it keep the import's user as their wallet identity, which is the correct identity for that passkey.

### 5. The lasting behaviour moves to `imported-wallets`
The two `wallet-import` requirements that still hold after the removal move, unchanged in substance, to a new capability `imported-wallets`: sign-in and transacting for imported credentials, and acting only where deployed. So does the guarantee that the audit entries are kept. The rest of `wallet-import`, and all of `legacy-giano-devnet` and `legacy-migration-example`, are removed.

### 6. Manifests and lockfile in their own commit
The removal also drops wallet-web's vitest dev dependency and direct wallet-core dependency, if nothing else in wallet-web uses them by then, and the `demos/legacy-migration` importer. Per the repository's rules, the manifest and lockfile change goes in a commit of its own. The lockfile is edited only in the affected importer blocks.

## Risks / Trade-offs

- **[A slot is `filled` and its upgrade has landed, but the import was never completed.]** → The account has the new passkey as an on-chain owner, but wallet-api has no credential for it, so the user cannot sign in to Giano. Mitigation: task 1.1 looks for such slots before the release. After the release the only path is manual: the account's owners still control it on chain.
- **[The client still calls the import routes after the release.]** → They get `404`. This is agreed with the client before the release (task 1.1).
- **[Audit entries name a slot id that no longer resolves.]** → Intended. The entry carries every field a reader needs (`imported-wallets`).

## Migration Plan

1. **Before the release:** run task 1.1, the manual checks, with the client.
2. **Release:** deploy wallet-api, which runs the new migration, and wallet-web together. Deploy wallet-api first if they cannot go at once: a wallet-web that still serves `?import=` only gets `404` from the claim.
3. **Rollback:** redeploy the previous version. The migration's data loss is limited to unfinished slots and import challenges, which a rollback does not need. The table and constraint are recreated by re-running `0016`'s statements by hand if imports must resume.

## Open Questions

- None about timing: it is decided by people, not by this change.
