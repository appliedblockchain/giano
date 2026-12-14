# Tasks

## 1. wallet-kit

- [x] 1.1 `RawWalletConfig` loses `allowedDappOrigins`, `rpId` and `branding`; `resolveWalletConfig` no longer reads them and fills the defaults.
- [x] 1.2 `loadWalletConfig` always reads `/v1/tenant-config`; the `tenantConfig` option goes. A 404 and every other failure keep the defaults and log a warning. Keep the 5-second timeout.
- [x] 1.3 Tests (`test/config.test.ts`): the tenant values win; an empty tenant list is kept; the defaults after a 404, a network error, a 500, two bad bodies and the timeout; an old file's three fields are ignored.
- [x] 1.4 Replace `.changeset/tenant-config-endpoint.md` with one major changeset that describes the end state.

## 2. wallet-web

- [x] 2.1 Remove the three fields from `docker/config.json.template`, `docker/config.multichain.json.template` and `public/config.json`, and the three variables from `docker/entrypoint.sh`.
- [x] 2.2 `src/main.tsx` stops passing `tenantConfig`.

## 3. Deployment files

- [x] 3.1 Remove the three variables from `deploy/docker-compose.{chain,e2e,infrastructure,infrastructure.aws,reference}.yml` and their comments, the Helm chart, `infra/iac/ecs_services.tf`, and the example env files.
- [x] 3.2 `docker-compose.chain.yml`: the tenant fixture reads `TENANT_ALLOWED_DAPP_ORIGINS`; update `deploy/contracts/operator.env.example` and `packages/contracts/scripts/rehearse.ts`.
- [x] 3.3 `scripts/spa-parity`: `collect-envs.mjs`, the wallet-web `env.json` files and their `expected.json`.
- [x] 3.4 Comments and READMEs that name the variables (`e2e/origins.mjs`, `e2e/README.md`, `docs/E2E-DEV-KEYS.md`).

## 4. Docs

- [x] 4.1 `specs/DEVELOPER-GUIDE.md` (§5.5a and the wallet-web variables), `specs/INTEGRATION.md`, `specs/WALLET-SDK-SPECS.md`, `specs/INFRASTRUCTURE.md` (R9, D17, D18, the wallet-web table), `specs/DEMO-SPECS.md`.

## 5. Verification

- [x] 5.1 `pnpm lint`; wallet-kit tests and type check; wallet-web type check.
- [x] 5.2 `node --test scripts/spa-parity/parity.test.mjs` and `node --test e2e/tenant-fixtures.test.mjs`. Done: both pass (34/34 and 1/1). The parity goldens of the nine success cases that predated `passkeyDevicePreference`, `platformApi` and the nginx rate-limit and body-size directives were recaptured from main with `capture-golden.mjs`; the error-case goldens are unchanged.
- [x] 5.3 `openspec validate remove-file-tenant-config --strict`.
- [x] 5.4 The e2e suite, if the stack runs locally. Done: the E2E workflow passed on main at d63968e1, which includes #395 (https://github.com/appliedblockchain/giano/actions/runs/49265429597).
