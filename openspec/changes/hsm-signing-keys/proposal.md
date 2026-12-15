# Proposal

## Why

A production-class Giano deployment with gas sponsorship cannot boot today. wallet-api refuses
`SPONSORSHIP_SIGNER_KIND=local` when `GIANO_DEPLOYMENT_CLASS=production`, on purpose. But nothing in the repository
implements the `hsm` path: `src/index.ts` calls `buildApp({ config, db })` without an `HsmSignerAdapter`, so
`hsm` fails at boot too (`specs/INFRASTRUCTURE.md` risk R14). This is item A1 of the production readiness report and
Notion ticket G8.

The tech lead also asked that the signing key be managed from the admin app, not only from environment variables. A
key switch through an environment variable needs a DevOps request and a redeploy, and it must be timed with the
on-chain transaction that registers the new key on each paymaster. With the configuration in the database, a platform
admin switches the key in paymaster-admin, after a signer admin has registered it in the same app.

The bundler executor keys are not in this change. They moved to Notion ticket G60, because the bundler has no
database access and needs its own design.

## What Changes

- Add a private workspace package, `packages/evm-hsm` (`@appliedblockchain/giano-evm-hsm`), that holds a copy of
  Applied Blockchain's `evm-hsm` code (core, aws, viem, mock) from `appliedblockchain/toolbox`. The published
  `@appliedblockchain/evm-hsm-*` packages cannot be installed yet (HTTP 403, an access-control problem that DevOps is
  fixing). The package is never published. When the published packages work, a later change replaces the copy.
- wallet-api: implement `HsmSignerAdapter` with an AWS KMS `ECC_SECG_P256K1` key, named by its key ARN (not an
  alias ARN). The stock image builds the adapter itself. Credentials come from the task role.
- wallet-api: check that the signer's address is in the paymaster's signer set (`isSigner`) before a chain is served
  for sponsorship. For `hsm`, an unregistered address refuses sponsorship on that chain only and is logged at error
  level. wallet-api does not exit, and a background check finds a later change. For `local`, it only logs a warning
  and does not block sponsorship, so the dev and e2e stacks keep their current start-up order.
- wallet-api: a key-service outage degrades the service. `/readyz` reports the signer unavailable and sponsorship
  returns `temporarily-unavailable`. Most of this exists. The change makes the health check reach the key service
  each time instead of a cached address.
- wallet-api: the active sponsorship signer (its kind, its KMS key ARN and its address) is stored in the database,
  with a version and an append-only history, like the chain relay policy. `SPONSORSHIP_SIGNER_KIND` and
  `SPONSORSHIP_SIGNER_KEY_REF` choose the key until the first switch, and are not read for the choice of key after
  that. wallet-api never writes the row at boot: only a switch writes it. Every replica uses a new key from its next
  request, with no restart. A private key is never stored in the database: a `local`
  signer still takes its key from `SPONSORSHIP_SIGNER_KEY_REF`. The environments with no admin app (`reference`, the
  Self-Hosted Deployment, and the local stacks `local-dev` and `local-sepolia`) cannot switch the row, so there each
  replica keeps signing with the key from its environment, and the row is not used.
- wallet-api: platform endpoints to read the signer, check a key, switch the signer and read its history. A switch
  to a KMS key is written only after the key signs a probe and its address is a signer on every reachable
  sponsoring chain.
- paymaster-admin: a *Sponsorship signer* tab that shows the active key, its address and its registration on each
  chain, switches the key, shows the history, and says when the previous key can be removed from the paymaster.
- Terraform: a pool of KMS keys for the sponsorship signer in each workspace (two by default), with `kms:Sign` on
  wallet-api's task role only. The account may read the public keys, so that DevOps can record each key's address. A
  platform admin can switch between the pool's keys with no DevOps request.
- Docs: a key-rotation runbook that uses the admin app, the key inventory (`docs/key-ceremony.md`), the stale
  `KmsSignerAdapter` / `createKmsSponsorshipSigner` names in `specs/PAYMASTER-SPECS.md`, and
  `specs/INFRASTRUCTURE.md` D15 and R14.
- Delivered as a stack of PRs: the plan, the KMS signer, the database configuration, the admin tab, Terraform, docs.

Not in this change:

- The bundler executor keys (Notion ticket G60).
- Proving R6 end to end (a sponsored UserOperation signed by KMS on a testnet chain). It needs the Terraform applied
  and the dev workspace switched to a KMS key. Who applies the Terraform and when are decided later.
- Switching any workspace to a KMS key or to the `production` class. The rest of G13 (prd chain settings) stays in
  G13.
- A key per chain. One key signs for every chain, as today.
- Moving other environment variables to the database.
- An alert on unexpected `kms:Sign` callers. It is listed as a follow-up.

## Capabilities

### New Capabilities

- `sponsorship-signer`: how wallet-api holds and uses the key that signs sponsorship authorisations: the signer
  kinds, the KMS key reference, the stored configuration and how a switch takes effect, the check against the
  paymaster's signer set, and the behaviour during a key-service outage.
- `platform-console-sponsorship-signer`: how platform admins read and switch the sponsorship signer through the
  platform API and paymaster-admin.

### Modified Capabilities

- `production-key-ceremony`: adds a requirement that the KMS sponsorship signer has a written rotation runbook, with
  no downtime, that switches the key in the admin app. It adds a requirement that the key inventory gives, for each
  workspace, the store in use today and the KMS keys it can switch to. It also makes a non-exportable key generated
  inside KMS by the DevOps Terraform an allowed ABIP-8 ceremony form, recorded with its key ARN and address.

## Impact

- Code: `services/wallet-api` (`src/index.ts`, `src/app.ts`, `src/config.ts`, `src/services/sponsorship-signer.ts`,
  `src/services/sponsorship-service.ts`, `src/services/chain-probe.ts`, a new KMS adapter module, a new signer
  configuration service, new platform routes, `src/db/schema.ts`), `services/paymaster-admin` (a new tab and its
  API client), new `packages/evm-hsm`.
- Database: migration `0019` adds the `sponsorship_signer` and `sponsorship_signer_history` tables.
- Images: the wallet-api Dockerfile copies and builds `packages/evm-hsm`.
- Deployment templates: `deploy/helm/giano` and `deploy/docker-compose.infrastructure.aws.yml` pass
  `SPONSORSHIP_SIGNER_KIND` and `SPONSORSHIP_SIGNER_KEY_REF` through as the signer before the first switch. The defaults stay `local`. The
  Helm readinessProbe moves from `/readyz` to `/readyz?signer=skip`. It still checks the database and the chains, and
  a signer outage does not take the pods out of service.
- Dependencies: `@aws-sdk/client-kms` and `@noble/curves` / `@noble/hashes`, exact versions at least 7 days old
  (ABIP-6, ABIP-7). The lockfile change goes in its own commit with its manifest.
- Configuration: no new variable. With `hsm`, `SPONSORSHIP_SIGNER_KEY_REF` is a KMS key ARN, and it becomes optional:
  without it, an `hsm` deployment boots with sponsorship unavailable until a platform admin sets a key. No existing
  deployment changes behaviour: with no row, each keeps signing with its current `local` signer, and nothing is written.
- API: new platform routes `GET /v1/platform/sponsorship-signer`, `POST /v1/platform/sponsorship-signer/check`,
  `PUT /v1/platform/sponsorship-signer` and `GET /v1/platform/sponsorship-signer/history`, in the OpenAPI document.
- Infrastructure: `infra/iac` gains KMS keys and IAM policies. Applying it is a DevOps step, decided later.
