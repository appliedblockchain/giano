# Proposal

## Why

Some clients embed a first-generation Giano wallet in their own app: the wallet runs on the client's origin, with the client's passkeys and backend, on EntryPoint v0.7. Moving them to Next Gen Giano without changing their users' addresses means upgrading each account in place:
- one v0.7 operation, signed by the account's existing passkey, adds a new wallet-origin passkey and switches the proxy to the Next Gen implementation;
- the address, funds and any contracts that name the address stay as they are.

The contracts already allow this, because the first-generation wallet is storage-compatible with Next Gen and UUPS-upgradeable by its owner. Giano's services do not:
- wallet-api only knows wallets it derived itself from the factory and the first passkey (`services/wallet-api/src/routes/webauthn.ts`, `computeWalletAddress`);
- the bundler relay and the paymaster bind every operation to that derived address;
- so an upgraded account cannot get a session, sponsorship or the stock wallet UI.

There is also no runnable reference for this migration. A reference app would show a client doing it end to end, with Next Gen Giano used exactly as every other integration uses it.

**This capability is temporary.** It exists for one client's migration, not as a general integration feature. When admins and engineers judge the migration done, it is removed by deploying a version of the Giano services without it, planned in the change `remove-wallet-import`. There is no switch to turn it off, no deadline, and no automatic check that the migration is done. Everything here is built so that removing it is a deletion: no published SDK gains API, and the record of each import survives in the audit log.

## What Changes

- **Wallet import in wallet-api.**
  - A tenant's backend opens an import slot with its admin key, for one of its users, an existing account address and one chain.
  - The wallet origin claims the slot with a single-use code and deposits a new passkey, with user verification. The deposit is inert.
  - After the account's own owner signs the upgrade, the tenant's backend completes the import. wallet-api binds the credential to the imported address only if the chain shows:
    - a Giano ERC-1967 proxy;
    - running the chain's Next Gen implementation, on the chain's EntryPoint;
    - with the new key as an owner.
  - From then on, sign-in, sessions, the relay and sponsorship work unchanged.
- **Wallet import in wallet-web only.**
  - The stock wallet serves an import page at `/?import=<claimCode>`. It creates the passkey, shows its fingerprint, and posts the key to the page that opened it, addressed to the import's return origin.
  - The import client and its tests live in wallet-web, which is not published. wallet-core and wallet-kit are unchanged, so removing the feature changes no SDK's public API and needs no SDK release.
- **A runbook, not the integration guide.** `docs/WALLET-IMPORT-RUNBOOK.md` documents the flow, marked time-limited, with how the migration ends. `specs/INTEGRATION.md` does not present imports to integrators.
- **First-generation Giano fixtures for local stacks.**
  - **Contracts:** a first-generation wallet built from Giano's own `GianoSmartWallet` with two overrides (EntryPoint v0.7, and presence-only passkey checks), and Giano's own factory pointed at it.
  - **Deployment:** an opt-in `legacy` profile of the e2e compose stack deploys them on Devnet A, together with EntryPoint v0.7 (from its public npm release, at its canonical address) and a digest-pinned Alto bundler for v0.7.
- **A reference client app, `demos/legacy-migration`.**
  - It is modelled on `services/custom-example`: "Escrow Market", a fictional marketplace that embeds a first-generation Giano wallet.
  - **Its own backend** registers passkeys and accounts, mints a demo dollar and opens escrows (contracts written for this example), and submits v0.7 operations through Alto.
  - **The migration** opens an import through Giano's admin API, opens the stock wallet's import page, has the user confirm the B2 batch with the old passkey, and completes the import.
  - **After the move**, the app uses Next Gen Giano only through `@appliedblockchain/giano-connector` against the stock wallet, wallet-api, bundler and paymaster. Nothing is stood in.
- **An e2e spec** drives the reference app on the real stack, including the refusals and the user-verification risk of first-generation passkeys.

No existing behaviour changes. Registration, pending additions, sessions and sponsorship keep their current rules.

## Capabilities

### New Capabilities
- `wallet-import` (**temporary**, removed by `remove-wallet-import`): bringing an existing, deployed Giano-compatible account under a tenant's management. It covers the tenant-authorised slot, the inert passkey deposit, the chain checks at completion, binding the credential to the imported address, and the wallet origin's import page.
- `legacy-giano-devnet` (**temporary**, removed with `wallet-import`): the first-generation Giano contracts, EntryPoint v0.7 and the v0.7 bundler that a local stack can run, so the migration can be reproduced against the real services.
- `legacy-migration-example` (**temporary**, removed with `wallet-import`): the reference client app that embeds a first-generation Giano wallet and migrates its users to Next Gen through the public Giano surface.

### Modified Capabilities
None. Sign-in, sessions, the relay's sender binding and sponsorship already work from `credentials.wallet_address`.

## Impact

- **wallet-api:**
  - Migration `0019_wallet_imports.sql`, and the challenge kind `wallet-import`.
  - Admin routes `/v1/admin/wallet-imports`, and wallet-origin routes `/v1/wallet-imports/claim[/fill]`.
  - The chain reads in `services/import-check.ts`, plus audit entries and the regenerated OpenAPI document.
- **wallet-web:** the import page and the import client, with unit tests (wallet-web gains vitest, and a direct dependency on wallet-core for its public fingerprint and key helpers).
- **wallet-core, wallet-kit:** unchanged. No changesets.
- **docs:** `docs/WALLET-IMPORT-RUNBOOK.md`.
- **e2e:**
  - `e2e/devnet/legacy/`: the first-generation Foundry project, its build output and a dependency-free deployer.
  - A `legacy` profile in `deploy/docker-compose.e2e.yml`, with the deployer and Alto.
  - Tenant fixture origins for `http://escrow.localhost`, and a portless route.
  - `tests/legacy/migration.spec.ts`.
- **demos/legacy-migration:** the reference app, in the root workspace, depending on the workspace connector.
- **Security review needed:**
  - The import makes the tenant sponsor an address wallet-api did not derive.
  - The tenant-admin gate and the chain checks are what keep that safe.
- **Out of scope:**
  - Production deployment of Next Gen on any particular network.
  - Co-owned (shared) first-generation wallets.
  - Sponsorship of the v0.7 upgrade operation: in the example, the account pays its own gas.
