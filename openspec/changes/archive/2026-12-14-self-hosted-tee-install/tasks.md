# Tasks

## 1. Local sponsorship key in a TEE

- [x] 1.1 Add `GIANO_KEY_CUSTODY` (`tee`, or unset; empty counts as unset) to wallet-api's config. With `tee`, the production check accepts `SPONSORSHIP_SIGNER_KIND=local`. Only `GIANO_ENVIRONMENT=reference` accepts `tee`.
- [x] 1.2 Config tests: accepted with `tee` on `reference`; refused when empty or unset; an unknown value refused; `tee` refused on any other environment.

## 2. Console configuration for `reference`

- [x] 2.1 `resolveEnvironment` takes `GIANO_CONSOLE_DOMAIN` and `GIANO_BOOTSTRAP_ADMINS`, validates them, and applies them only to `reference`.
- [x] 2.2 `config.ts` reports a bad value as a config issue; `init.ts` passes both values.
- [x] 2.3 Tests: no values; both values; domain only; refused on another environment; admins without a domain; bad domains; bad, empty and duplicate admins; ids the admin table accepts; admin routes registered for a `reference` console.

## 3. Privacy review

- [x] 3.1 Review each bundler method and the logs (design, "Privacy review").
- [x] 3.2 Decide on the log serializer: a separate pull request, stacked on this one (design, "Privacy review").
- [x] 3.3 Add the log serializer to wallet-api and the bundler (`src/log-serializers.ts`). A viem or ox error, or an error that one caused, is logged with its `shortMessage` and its stack's frames only. A chain's `unreachable` failure keeps a failure category (`timeout`, `http 429`), not the error's message. The bundler's send failure carries viem's `shortMessage` and the node's own error text, not viem's message. wallet-api's paymaster balance read failure answers with a category.

## 4. Separate bundler lookup URL

- [x] 4.1 Add `bundler.lookupRpcUrl` to the chain document schema.
- [x] 4.2 The bundler reads the two lookups through it, else through its submission RPC. The chain waits while the lookup RPC is unreachable or reports another chain ID.
- [x] 4.3 Tests: config parsing and validation; lookups read a second node of the same chain while estimation and submission read the chain's RPC; a lookup RPC on another chain, or unreachable, keeps the chain waiting.

## 5. Contract deploy from the install's own key

- [x] 5.1 `activateSelfHosted` in `deploy/config.ts`; `classDeployer` and `isClassDeployer` know it.
- [x] 5.2 `core --self-hosted`, refused outside `core`, on a local chain, without a key, for a canonical deployer, and during a rehearsal.
- [x] 5.3 `SELF_HOSTED=true` in `scripts/deployer-entrypoint.mjs`.
- [x] 5.4 Tests: the mainnet plan with and without the flag; an override still refused; the entrypoint passes the flag to `core` only.

## 6. Docs

- [x] 6.1 `specs/INTEGRATION.md`, `deploy/docker-compose.reference.yml`, `docs/key-ceremony.md`, `specs/DEVELOPER-GUIDE.md`, `specs/PAYMASTER-SPECS.md`, `deploy/contracts/README.md`, `packages/contracts/README.md`.
- [x] 6.2 Changeset for `@appliedblockchain/giano-contracts`.

## 7. Verification

- [x] 7.1 `pnpm lint`; wallet-api, bundler and contracts tests and type checks.
- [x] 7.2 Giano reviewers accept the two relaxed rules (tasks 1 and 5). Done: Rui Sereno accepted both ("1: accept. 2: accept.") on 2026-12-14, https://github.com/appliedblockchain/giano/pull/428#issuecomment-7697225740
- [x] 7.3 `openspec validate self-hosted-tee-install --strict`.
