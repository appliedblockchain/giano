# Tasks

PR 0 of the stack (design D7) holds only this change, so it has no tasks here. Groups 1 and 2 are PR 1, and groups 3,
4 and 5 are PRs 2, 3 and 4.

## 1. Shared package: `packages/evm-hsm` (PR 1)

- [ ] 1.1 Add `packages/evm-hsm` (`@appliedblockchain/giano-evm-hsm`, `"private": true`) with exact-version
      dependencies on `@aws-sdk/client-kms`, `@noble/curves` and `@noble/hashes` (each published at least 7 days ago),
      peer `viem`, and run `pnpm install`. Commit the manifest and the lockfile alone. Verify:
      `pnpm install --frozen-lockfile` passes and `node scripts/check-pinned-versions.mjs` passes.
- [ ] 1.2 Copy the `core`, `aws`, `viem` and `mock` sources and tests from `appliedblockchain/toolbox`
      `packages/evm-hsm` at a recorded commit into `src/core`, `src/aws`, `src/viem` and `src/mock`, leaving out the
      ethers adapters. Apply only format and import changes. Write a README with the upstream commit, version 2.0.2
      and the replacement plan. Verify: `pnpm -F @appliedblockchain/giano-evm-hsm test` and `typecheck` pass.
- [ ] 1.3 Add the package's build (subpath exports `./core`, `./aws`, `./viem`, `./mock`), add it to the changeset
      `ignore` list, and add a job for it in `scripts/ci-local.jobs.mjs` and CI if the workspace needs one. Verify:
      `pnpm -F @appliedblockchain/giano-evm-hsm build` writes `dist`, `pnpm changeset status` does not list it, and
      `node scripts/ci-local.mjs --list` shows the package's checks.

## 2. wallet-api: KMS sponsorship signer (PR 1)

- [ ] 2.1 Add `src/services/kms-signer-adapter.ts` (design D2): address, 65-byte `r ‖ s ‖ v` signature, and a `ping`
      that calls `GetPublicKey` uncached with a 5-second result cache. Unit tests with a fake KMS client that signs
      with a known key and returns DER, including a high-`s` signature. Verify: the tests show the signature
      recovers to the known address with a low `s`, and that `ping` fails when the fake client fails.
- [ ] 2.2 Add a test that `createHsmSponsorshipSigner` over the KMS adapter gives the same signature as
      `createLocalSponsorshipSigner` for the same key and payload. Verify: `pnpm -F @appliedblockchain/giano-wallet-api test`.
- [ ] 2.3 `config.ts`: with `SPONSORSHIP_SIGNER_KIND=hsm`, require `SPONSORSHIP_SIGNER_KEY_REF` to be a KMS key or
      alias ARN (design D3), and update the comments. Verify: config tests for a valid key ARN, a valid alias ARN, and
      a refused hex key or plain string.
- [ ] 2.4 `src/index.ts`: build the KMS adapter when sponsorship is on and the kind is `hsm`, and pass it to
      `buildApp`. Update the error text in `app.ts` `createSigner`. Verify: a test or boot check that `hsm` with a
      key ARN builds the HSM signer, and `local` stays unchanged.
- [ ] 2.5 Signer-set check (design D4): read the signer address, check `isSigner` on each ready sponsoring chain at
      boot, keep `signerRegistered` on the chain entry, exit for `hsm` with `false`, warn for `local`, and refuse
      sponsorship with `temporarily-unavailable` (cause `signer`) on a chain whose value is not `true`. Verify: tests
      for each spec scenario of "The signer is in the paymaster's signer set before a chain is sponsored".
- [ ] 2.6 Run the signer-set check in the background prober for each sponsoring chain, and log a change of value once.
      Verify: tests for a chain that recovers, a KMS that recovers, and an address removed while running.
- [ ] 2.7 Outage tests for "A key-service outage degrades sponsorship without a crash": `/readyz` 503 with the
      signer message while the fake KMS fails, sponsorship `temporarily-unavailable`, and recovery without a
      restart. Verify: `pnpm -F @appliedblockchain/giano-wallet-api test`.
- [ ] 2.8 Copy and build `packages/evm-hsm` in `services/wallet-api/Dockerfile`. Verify: the image builds and its
      `/healthz` answers in the local CI image job.
- [ ] 2.9 Update the wallet-api environment documentation for `SPONSORSHIP_SIGNER_KEY_REF` with `hsm` (the service
      README or `.env.example`, wherever the variable is documented today). Verify: `grep` finds the ARN format in
      that document.
- [ ] 2.10 Run `pnpm lint`, the wallet-api and evm-hsm tests and typechecks, and `node scripts/ci-local.mjs`.
      Verify: all pass, then open PR 1 as a draft with "(G8)" in its title.

## 3. bundler: executor keys in KMS (PR 2)

- [ ] 3.1 `config.ts`: add `BUNDLER_EXECUTOR_KIND` and `BUNDLER_EXECUTOR_KEY_REFS`, return executor descriptions
      instead of accounts (design D3), refuse a mixed configuration and invalid or repeated ARNs. Verify: config tests
      for each spec scenario of "Executor keys come from the environment or from KMS".
- [ ] 3.2 Replace `PrivateKeyAccount` with `LocalAccount` in `config.ts`, `registry.ts` and `submitter.ts`. Verify:
      `pnpm -F @appliedblockchain/giano-bundler typecheck` and the existing tests pass unchanged.
- [ ] 3.3 `index.ts`: resolve descriptions into lanes at boot, with a KMS lane that does not answer starting
      unavailable, and refuse two references that resolve to the same address. Verify: tests with the `mock`
      provider and a failing fake provider.
- [ ] 3.4 `submitter.ts`: lane availability (design D5): skip unavailable lanes in `acquire`, mark a lane unavailable
      on a signing error, retry the operation once on another lane, keep the pending transaction when re-pricing
      cannot be signed, and a 30-second background check that returns lanes to the pool. Verify: tests for each
      scenario of "A key-service failure takes a lane out of service, not the process".
- [ ] 3.5 `rpc.ts`: an `available` field for each lane in `/health` and `giano_executors`, and `/health` 503 while no
      lane is available. Verify: RPC tests for both responses.
- [ ] 3.6 Copy and build `packages/evm-hsm` in `services/bundler/Dockerfile`, and document the two new variables
      wherever `BUNDLER_EXECUTOR_PRIVATE_KEYS` is documented today. Verify: the image builds in the local CI image job,
      and `grep` finds both variables in that document.
- [ ] 3.7 Run `pnpm lint`, the bundler tests and typecheck, and `node scripts/ci-local.mjs`. Verify: all pass, then
      open PR 2 as a draft, stacked on PR 1.

## 4. Terraform: keys, IAM and per-workspace settings (PR 3)

- [ ] 4.1 Add the `task_role_name` output to `modules/aws/ecs-service`. Verify: `terraform validate`.
- [ ] 4.2 Add the KMS keys and aliases for the sponsorship signer and `bundler_executor_lanes[workspace]` executors,
      with key policies limited to each service's task role, and `prevent_destroy` (design D6). Verify:
      `terraform validate` and the repository's Terraform CI check.
- [ ] 4.3 Add the task-role policies with `kms:Sign` and `kms:GetPublicKey` on each service's own keys only. Verify:
      `terraform plan` on `dev` (if the developer can run it) shows only new keys, aliases and policies.
- [ ] 4.4 Add the `giano_deployment_class`, `sponsorship_signer_kind` and `bundler_executor_kind` maps with the
      current values for every workspace, and switch the environment and secrets of wallet-api and the bundler on
      them. Verify: `terraform plan` on `dev` shows no change to either task definition.
- [ ] 4.5 Update the comments in `ecs_services.tf` and `specs/INFRASTRUCTURE.md` where they describe the hard-coded
      class and signer kind. Verify: `grep` finds no claim that the values are hard-coded. Open PR 3 as a draft,
      stacked on PR 2.

## 5. Docs: runbook and stale names (PR 4)

- [ ] 5.1 Write the rotation runbook for the sponsorship signer and the executor keys (spec "HSM-held keys have a
      rotation runbook without downtime"), linked from `docs/key-ceremony.md`. Verify: each step names who does it
      and the command or console action.
- [ ] 5.2 Update the key inventory in `docs/key-ceremony.md` for the bundler executor (KMS in production) and the
      sponsorship signer (`SPONSORSHIP_SIGNER_KEY_REF` is a KMS ARN). Verify: the "Inventory lookup" scenario reads
      true.
- [ ] 5.3 Replace `KmsSignerAdapter` and `createKmsSponsorshipSigner` in `specs/PAYMASTER-SPECS.md` with the real
      names, and update `specs/INFRASTRUCTURE.md` D15, §10.4 and R14. Verify: `grep -rn "KmsSignerAdapter\|createKmsSponsorshipSigner" specs docs` finds nothing.
- [ ] 5.4 Run `pnpm lint` and `node scripts/ci-local.mjs`. Verify: both pass, then open PR 4 as a draft, stacked on
      PR 3.

## Workflow follow-up

- Archive this change in PR 4, the last PR of the stack that touches it.
- Later, not in this change: decide who applies the Terraform (proposal: DevOps), and prove R6 on the `dev`
  workspace with `sponsorship_signer_kind = "hsm"` and class `testnet`.
- Replace `packages/evm-hsm` with the published `@appliedblockchain/evm-hsm-*` packages once they install.
- Follow-up ticket: an alert on unexpected `kms:Sign` callers.
