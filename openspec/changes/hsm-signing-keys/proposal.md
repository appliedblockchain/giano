# Proposal

## Why

A production-class Giano deployment with gas sponsorship cannot boot today. wallet-api refuses
`SPONSORSHIP_SIGNER_KIND=local` when `GIANO_DEPLOYMENT_CLASS=production`, on purpose. But nothing in the repository
implements the `hsm` path: `src/index.ts` calls `buildApp({ config, db })` without an `HsmSignerAdapter`, so
`hsm` fails at boot too (`specs/INFRASTRUCTURE.md` risk R14). This is item A1 of the production readiness report and
Notion ticket G8.

The bundler has the same weakness with less at stake. Its executor keys sit in an environment variable
(`BUNDLER_EXECUTOR_PRIVATE_KEYS`). Giano has told its first production customer that both wallet-api and the bundler
will sign with HSM keys, so G8 now covers both (ticket requirements R7 to R10).

## What Changes

- Add a private workspace package, `packages/evm-hsm` (`@appliedblockchain/giano-evm-hsm`), that holds a copy of
  Applied Blockchain's `evm-hsm` code (core, aws, viem, mock) from `appliedblockchain/toolbox`. The published
  `@appliedblockchain/evm-hsm-*` packages cannot be installed yet (HTTP 403, an access-control problem that DevOps is
  fixing). The package is never published. When the published packages work, a later change replaces the copy.
- wallet-api: implement `HsmSignerAdapter` with an AWS KMS `ECC_SECG_P256K1` key. With
  `SPONSORSHIP_SIGNER_KIND=hsm`, `SPONSORSHIP_SIGNER_KEY_REF` is the key's key ARN (not an alias ARN), and the
  stock image builds the
  adapter itself. Credentials come from the task role.
- wallet-api: at boot, and before a chain is served for sponsorship, check that the signer's address is in the
  paymaster's signer set (`isSigner`). For `hsm`, an unregistered address refuses sponsorship on that chain only and
  is logged at error level. wallet-api does not exit, and a background check finds a later change. For `local`, it
  only logs a warning and does not block sponsorship, so the dev and e2e stacks keep their current start-up order.
- wallet-api: a key-service outage degrades the service. `/readyz` reports the signer unavailable and sponsorship
  returns `temporarily-unavailable`. Most of this exists. The change makes the health check reach the key service
  each time instead of a cached address.
- bundler: new settings `BUNDLER_EXECUTOR_KIND` (`local` by default, or `hsm`) and `BUNDLER_EXECUTOR_KEY_REFS`
  (KMS key ARNs, one per lane). The bundler accepts any viem `LocalAccount`, not only `PrivateKeyAccount`. A lane whose
  key service fails is marked unavailable and does not take work. The process does not crash.
- Terraform: KMS keys for the sponsorship signer and the executor lanes, `kms:Sign` and `kms:GetPublicKey` on each
  service's own task role only, and per-workspace values for the signer kind, the executor kind and the deployment
  class. Every workspace keeps its current values (`local`, `testnet`) in this change.
- Docs: a key-rotation runbook for both keys, the key inventory (`docs/key-ceremony.md`), the stale
  `KmsSignerAdapter` / `createKmsSponsorshipSigner` names in `specs/PAYMASTER-SPECS.md`, and
  `specs/INFRASTRUCTURE.md` D15 and R14.
- Delivered as a stack of four PRs: wallet-api, bundler, Terraform, docs.

Not in this change:

- Proving R6 end to end (a sponsored UserOperation signed by KMS on a testnet chain). It needs the Terraform applied
  and the dev workspace switched to `hsm`. Who applies the Terraform and when are decided later.
- Switching any workspace to `hsm` or to the `production` class. The rest of G13 (prd chain settings) stays in G13.
- G14 (two bundler tasks sharing an executor key) stays its own ticket.
- A bundler refusal of local keys in a production class. The bundler has no deployment class today.
- An alert on unexpected `kms:Sign` callers. It is listed as a follow-up.

## Capabilities

### New Capabilities

- `sponsorship-signer`: how wallet-api holds and uses the key that signs sponsorship authorisations: the signer
  kinds, the KMS key reference, the boot check against the paymaster's signer set, and the behaviour during a
  key-service outage.
- `bundler-executor-keys`: how giano-bundler holds the executor keys that sign and pay for `handleOps`
  transactions: local or KMS keys, one key per lane, and lane availability when the key service fails.

### Modified Capabilities

- `production-key-ceremony`: adds a requirement that HSM-held keys (the sponsorship signer and the bundler executors)
  have a written rotation runbook. The sponsorship signer rotates with no downtime. An executor rotation has one
  short, planned bundler interruption, the same as any bundler deploy, until G14 allows a handover. It adds a
  requirement that the key inventory gives, for each workspace, the store in use today and the KMS key it uses once
  it switches to `hsm`. It also makes a non-exportable key generated
  inside KMS by the DevOps Terraform an allowed ABIP-8 ceremony form, recorded with its key ARN and address.

## Impact

- Code: `services/wallet-api` (`src/index.ts`, `src/app.ts`, `src/config.ts`, `src/services/sponsorship-signer.ts`,
  a new KMS adapter module, `src/services/chain-probe.ts`), `services/bundler` (`src/config.ts`,
  `src/submitter.ts`, `src/rpc.ts`, `src/index.ts`, `src/registry.ts`), new `packages/evm-hsm`.
- Images: the wallet-api and bundler Dockerfiles copy and build `packages/evm-hsm`.
- Deployment templates: `deploy/helm/giano` (`templates/bundler.yaml`, `values.yaml`),
  `deploy/docker-compose.infrastructure.aws.yml` and `deploy/infrastructure.aws.env.example`. They make
  `BUNDLER_EXECUTOR_PRIVATE_KEYS` optional with `hsm`, and pass the executor kind, the executor key references and the
  sponsorship signer kind through. The defaults stay `local`.
- Dependencies: `@aws-sdk/client-kms` and `@noble/curves` / `@noble/hashes`, exact versions at least 7 days old
  (ABIP-6, ABIP-7). The lockfile change goes in its own commit with its manifest.
- Configuration: new bundler variables `BUNDLER_EXECUTOR_KIND` and `BUNDLER_EXECUTOR_KEY_REFS`. The meaning of
  `SPONSORSHIP_SIGNER_KEY_REF` with `hsm` becomes a KMS key ARN. No existing deployment changes behaviour: the
  defaults stay `local`.
- Infrastructure: `infra/iac` gains KMS keys, IAM policies and three per-workspace maps. Applying it is a DevOps step,
  decided later.
