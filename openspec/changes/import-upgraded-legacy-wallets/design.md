# Design

## Context

See proposal.md, Why. The current state that shapes this design:

- **Registration derives the wallet.** `/v1/webauthn/registration/verify` computes `walletAddress` from the chain's factory and the new key, then stores it on the `credentials` row. The session, relay, paymaster and sponsorship all read `credentials.wallet_address`, which is copied onto `sessions.wallet_address`.
- **Pending additions are the precedent.** They are a claim code, an inert slot filled by a registration ceremony of its own challenge kind, a chain-confirmed bind, and an audit log (`routes/wallet-management.ts`). An import is the same shape, with two differences:
  - the authority is the tenant's backend, not an existing session;
  - the owner change is signed outside Giano, by the account's first-generation passkey through EntryPoint v0.7.
- **The first-generation wallet differs from Next Gen only in its EntryPoint and its user-verification rule.** Both are `virtual` in `packages/contracts/src/GianoSmartWallet.sol`: `entryPoint()` and `_isValidSignature`.
  - The account's storage is the ERC-7201 MultiOwnable slot and UUPS's ERC-1967 slot, so a subclass that adds no storage upgrades cleanly.
  - Both generations use Giano's factory, which deploys Solady's ERC-1967 proxy, so the runtime code is the same bytes. A test checks this.
- **Integrations reach Giano through the connector SDK.** `services/custom-example` uses only `@appliedblockchain/giano-connector`. Its wallet is the stock wallet-web on the tenant's origin, with the real wallet-api, bundler and paymaster behind it. The example in this change does the same for everything Next Gen.

## Goals / Non-Goals

**Goals:**
- An imported wallet is indistinguishable from a derived one after completion, everywhere downstream of `credentials.wallet_address`.
- wallet-api never binds an address the chain does not show to be a Next Gen Giano wallet owned by the imported key.
- The reference app runs against the unmodified e2e stack. The only additions are opt-in: the `legacy` profile and one more allowed dApp origin.
- Everything in the repository is Giano's own code or public dependencies. The example is a fictional app, and its escrow and token contracts are written for it.
- **Removable by deletion.** Imports serve one client's migration and are removed afterwards by deploying a version without them (decision 9).

**Non-Goals:**
- **A v0.7 path in giano-bundler or the paymaster.** The first-generation side keeps its own v0.7 bundler.
- **Importing accounts that are not Giano proxies.**
- **Registering the first-generation passkey in wallet-api.** Its RP ID is the client's origin, so it cannot authenticate on the wallet origin. It stays an on-chain owner, which the user can remove from wallet-web.
- **Sponsoring the v0.7 upgrade operation.** In the example the account pays its own gas.
- **A switch, a deadline or a completion check.** No setting enables or disables imports, per tenant or globally, and no date closes them. Admins and engineers decide when the migration is done; the feature then goes by deploying a version without it.
- **Offering imports to other tenants or integrators.** The routes work for any tenant's admin key, but nothing documents them as an integration feature.

## Decisions

### 1. The tenant's backend authorises an import
An import opens with the tenant admin key and names the external user and the address.
- The chain checks prove that the new key controls the account. They do not prove that the tenant should pay gas for that address, or that the address belongs to that user; only the tenant can say that.
- Alternatives considered:
  - an open endpoint: anyone could make a tenant sponsor any address;
  - a signature from the first-generation key: it would need that RP ID inside wallet-api, and presence-only verification.

### 2. A separate `wallet_imports` table and challenge kind `wallet-import`
An import may come before its user exists, and binds an address no credential has yet. `pending_additions` requires a user and a session's wallet, so reusing it would weaken both. The separate challenge kind keeps registration and pending-addition fills from redeeming an import challenge, and the other way round.

### 3. The chain checks
- **At open:** the address has code, and it is the Giano proxy; no live credential of the tenant is bound to the address; the user has no active credential.
- **At complete:** all of the open checks again, plus:
  - the ERC-1967 implementation equals `factory.implementation()`;
  - `entryPoint()` equals the chain's EntryPoint;
  - `isOwnerPublicKey(x, y)` is true.
- An unreadable chain answers `503` and changes nothing. Owner-check's rule applies: `null` means unknown, never no.

### 4. Completion issues no session
The tenant's backend completes the import once its v0.7 operation landed. The user then signs in through the stock wallet's ordinary ceremony, which the connector SDK triggers on `eth_requestAccounts`.

### 5. The key hand-off is a documented wallet URL
The app opens `<walletUrl>/?import=<claimCode>`. The stock wallet:
1. claims the code;
2. creates the passkey with user verification;
3. deposits it;
4. shows its fingerprint;
5. posts `{type: "giano:wallet-import", walletAddress, chainId, x, y, fingerprint}` to `window.opener`, with `targetOrigin` set to the slot's return origin.

The opener's origin cannot be read across origins, so the browser enforces delivery. The return origin is checked against the tenant's `allowedDappOrigins` when the import is opened.

The app checks the key against the admin read before it asks for a signature, and shows the fingerprint next to the confirm button.

The connector SDK has no import method: this is a one-time migration step, and an SDK method would need a connector release before any client could use it. For the same reason the wallet origin's import client lives in wallet-web (decision 9).

### 6. First-generation contracts: Giano's code plus overrides, built in `e2e/devnet/legacy`
- **What lives there.** `e2e/devnet/legacy` is a Foundry project. It imports `GianoSmartWallet` and `GianoSmartWalletFactory` from `packages/contracts/src` through remappings into that package's `lib` and `node_modules`, and adds:
  - `LegacyGianoSmartWallet`, with the two overrides;
  - the example's `Escrow`, `EscrowFactory` (with OpenZeppelin `Clones`) and `DemoDollar` (an OpenZeppelin ERC-20 with an open `mint`, 6 decimals).
- **The build step.** `node build.mjs`:
  1. runs `forge build`;
  2. takes EntryPoint v0.7 from `@account-abstraction/contracts@0.7.0`, whose init code reaches the canonical address with the canonical salt;
  3. writes `contracts.json`, with each contract's ABI, init code (including constructor arguments), salt and CREATE2 address.
- **The deployer.** `deploy.mjs` is dependency-free and uses `fetch` only. It sends each init code to the deterministic-deployment proxy (`0x4e59…956c`, predeployed by anvil) from an unlocked anvil account, then verifies the code at each committed address.

### 7. Alto for v0.7, opt-in
The `legacy` profile adds two services:
- **`legacy-deployer`:** a `node:24-alpine` one-shot running `deploy.mjs` against `anvil`.
- **`alto-legacy`:**
  - `ghcr.io/pimlicolabs/alto:v1.2.8`, pinned by digest;
  - EntryPoint v0.7, safe mode off (anvil has no debug tracer);
  - executors on anvil accounts 7 and 8, the utility key on account 9;
  - published on `127.0.0.1:4380`, and dependent on the deployer.

The default stack, and every existing spec, are untouched.

### 8. The reference app: a host-side server, like the e2e fixtures
`demos/legacy-migration` is one Node process: an HTTP API plus Vite in middleware mode. It is routed by portless at `escrow.localhost`.
- **The backend** stands for the client's own backend. It:
  - keeps a JSON store of users and escrows;
  - registers accounts through the first-generation factory and funds them with test ETH;
  - mints demo dollars and opens escrows as the operator (anvil account 6);
  - proxies v0.7 bundler calls to Alto;
  - adds the token and each escrow to the stock tenant's sponsorship allowlist;
  - opens, reads and completes imports with the stock tenant's admin key.
- **The page's first-generation half** signs v0.7 operations with the user's passkey (RP ID `escrow.localhost`), through a small viem smart account written for the example.
- **The page's Next Gen half** is `createGianoWalletProvider` from the workspace connector, pointed at `http://wallet.localhost`.
- **Tenant:** the app is a dApp of the stock tenant, so `http://escrow.localhost` joins that tenant's `allowedDappOrigins` and `corsOrigins`, and wallet-web's `GIANO_ALLOWED_DAPP_ORIGINS`.

### 9. Temporary by construction
Removal is a deletion with no compatibility cost:
- **No published SDK surface.** The import client (claim, passkey creation, deposit, the opener message, and making the import's user the browser's wallet identity) lives in `services/wallet-web/src/import`, which is not published. It uses only wallet-core's public exports, plus small local copies of two unexported helpers: the WebAuthn registration serializer and the 37-byte user-handle layout. wallet-core and wallet-kit are unchanged, so removal needs no SDK release and breaks no integrator.
  - Alternative considered: exporting it from wallet-core and wallet-kit, where the code would sit next to the pending-addition client. Removing exports from published packages is a breaking change, two major releases for a one-off tool.
  - Cost: the browser-identity step writes wallet-kit's two storage keys (`giano:external-user-id`, `giano:session-token`) from wallet-web. A test pins the key names.
- **The audit log is the lasting record.** `import-completed` is written in the binding's transaction and carries the address, the user, the chain, the credential, and the key with its fingerprint. Dropping `wallet_imports` at removal loses nothing a reader needs.
- **The schema undoes cleanly.** `challenges.kind` is a check constraint, not a Postgres enum: removal deletes the `wallet-import` challenges and recreates the constraint, then drops the table.
- **Docs.** `docs/WALLET-IMPORT-RUNBOOK.md` describes the flow, marked time-limited, and how the migration ends. The integration guide does not mention imports.
- **Removal is planned now,** as the change `remove-wallet-import`, with what goes, what stays and what to check before deploying it.

## Risks / Trade-offs

- **[Sponsorship for an address wallet-api did not derive.]** → The tenant admin gate and the Next Gen implementation check. The account is then a Giano wallet under the usual self-call and sponsorship rules.
- **[A first-generation passkey without UV becomes unusable after the upgrade.]** → The imported key proved UV at fill, so the wallet always keeps a usable owner. The example and the e2e spec show the case.
- **[Upgrade lands, completion never runs, or runs late.]** → Completion is idempotent, and a filled slot stays completable after its 24-hour window, when it reads as expired. The chain check is what authorises the binding, and once the upgrade has landed the deposited key is the user's only way back into Giano: a new import would need a new key that only an existing owner can add, and a presence-only first-generation key cannot sign on v0.9. Expiry stops claim and fill only.
- **[The user connects before completion.]** → wallet-web makes the import's user the browser's wallet identity at the deposit, so a connect before completion would register a new, derived wallet, and completion would then be refused with `import-user-has-credential`. Registration therefore refuses a user with an open slot, or a filled one inside its window, with `409 import-in-progress`, both at options and at verify.
- **[The Alto version drifts from what clients run.]** → It is pinned by digest. The example needs only the standard v0.7 bundler RPC.
- **[Imports in flight when the feature is removed.]** → An `open` or `filled` slot is lost; a `filled` slot whose upgrade landed leaves an on-chain owner with no credential. The runbook has engineers look for such slots before deploying the removal.
- **[The import client duplicates two small wallet-core helpers.]** → They are the registration serializer and the user-handle layout, both stable wire formats. Unit tests pin them, and the e2e spec signs in with a passkey created through them.
- **[The legacy contracts compile against `packages/contracts` sources.]** → A change to `GianoSmartWallet` changes the first-generation init code. The build step's committed addresses then change, and the deployer fails loudly until `build.mjs` runs again.

## Migration Plan

All additive. The routes require the tenant admin key, and the `legacy` profile is opt-in. Reverting the code leaves imported credentials working, because they are ordinary credentials rows.

Removal is the change `remove-wallet-import`, deployed when admins and engineers judge the migration done. The steps before it are in `docs/WALLET-IMPORT-RUNBOOK.md` §4.

## Open Questions

- The default slot lifetimes (open 10 minutes, completable 24 hours) are configurable, and can be tuned with real clients before production.
