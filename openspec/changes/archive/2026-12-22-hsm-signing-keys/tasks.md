# Tasks

PR 0 of the stack (design D8) holds only this change, so it has no tasks here. Groups 1 and 2 are PR 1, and groups 3
to 6 are PRs 2 to 5.

## 1. Shared package: `packages/evm-hsm` (PR 1)

- [x] 1.1 Add `packages/evm-hsm` (`@appliedblockchain/giano-evm-hsm`, `"private": true`) with exact-version
      dependencies on `@aws-sdk/client-kms`, `@noble/curves` and `@noble/hashes` (each published at least 7 days ago),
      peer `viem`, and run `pnpm install`. Commit the manifest and the lockfile alone. Verify:
      `pnpm install --frozen-lockfile` passes and `node scripts/check-pinned-versions.mjs` passes.
- [x] 1.2 Copy the `core`, `aws`, `viem` and `mock` sources and tests from `appliedblockchain/toolbox`
      `packages/evm-hsm` at a recorded commit into `src/core`, `src/aws`, `src/viem` and `src/mock`, leaving out the
      ethers adapters. Apply only format and import changes. Write a README with the upstream commit, version 2.0.2
      and the replacement plan. Verify: `pnpm -F @appliedblockchain/giano-evm-hsm test` and `typecheck` pass.
- [x] 1.3 Add the package's build (subpath exports `./core`, `./aws`, `./viem`, `./mock`), add it to the changeset
      `ignore` list, and add a job for it in `scripts/ci-local.jobs.mjs` and CI if the workspace needs one. Verify:
      `pnpm -F @appliedblockchain/giano-evm-hsm build` writes `dist`, `pnpm changeset status` does not list it, and
      `node scripts/ci-local.mjs --list` shows the package's checks.

## 2. wallet-api: KMS sponsorship signer (PR 1)

- [x] 2.1 Add `src/services/kms-signer-adapter.ts` (design D2): address, 65-byte `r ‖ s ‖ v` signature, a `ping`
      that runs the signing probe (`Sign` on the fixed probe digest, recovered to the cached address) uncached with a
      5-second result cache, and a 5-second deadline on every KMS call. Unit tests with a fake KMS client that signs
      with a known key and returns DER, including a high-`s` signature. Verify: the tests show the signature recovers
      to the known address with a low `s`, that `ping` fails when the fake client fails, that `ping` fails when
      `GetPublicKey` succeeds but `Sign` is refused, and that `signDigest` and `ping` fail at the deadline when
      the fake client never answers.
- [x] 2.2 Add a test that `createHsmSponsorshipSigner` over the KMS adapter gives the same signature as
      `createLocalSponsorshipSigner` for the same key and payload. Verify: `pnpm -F @appliedblockchain/giano-wallet-api
      test`.
- [x] 2.3 `config.ts`: with `SPONSORSHIP_SIGNER_KIND=hsm`, require `SPONSORSHIP_SIGNER_KEY_REF` to be a KMS key ARN
      (design D2), and update the comments. Verify: config tests for a valid key ARN, and a refused alias ARN, hex key
      or plain string.
- [x] 2.4 `src/index.ts`: build the KMS adapter when sponsorship is on and the kind is `hsm`, and pass it to
      `buildApp`. Update the error text in `app.ts` `createSigner`. Verify: a test or boot check that `hsm` with a
      key ARN builds the HSM signer, and `local` stays unchanged.
- [x] 2.5 Signer-set check (design D4): read the signer address, check `isSigner` on each ready sponsoring chain at
      boot, and keep `signerRegistered` on the chain entry. Never exit because of the check. With `hsm`, refuse
      sponsorship with `temporarily-unavailable` (cause `signer`) on a chain whose value is not `true`, and log a
      `false` at error level. With `local`, only warn, and never block sponsorship. Verify: tests for each spec
      scenario of "The signer is in the paymaster's signer set before a chain is sponsored", and that existing tests
      whose chain entries have no `signerRegistered` still pass with `local`.
- [x] 2.6 Run the signer-set check in the background prober for each sponsoring chain, and log a change of value once.
      Verify: tests for a chain that recovers, a KMS that recovers, an address added after boot, and an address
      removed while running.
- [x] 2.7 Outage tests for "A key-service outage degrades sponsorship without a crash": `/readyz` 503 with the
      signer message while the fake KMS fails, sponsorship `temporarily-unavailable`, the same two results when the
      fake KMS never answers (the request does not wait past the deadline), and recovery without a restart. Verify:
      `pnpm -F @appliedblockchain/giano-wallet-api test`.
- [x] 2.8 Copy and build `packages/evm-hsm` in `services/wallet-api/Dockerfile`. Verify: the image builds and its
      `/healthz` answers in the local CI image job.
- [x] 2.9 Update the wallet-api environment documentation for `SPONSORSHIP_SIGNER_KEY_REF` with `hsm` (the service
      README or `.env.example`, wherever the variable is documented today). Verify: `grep` finds the ARN format in
      that document.
- [x] 2.10 Deployment templates (the environment's signer of design D3): in `deploy/docker-compose.infrastructure.aws.yml` and
      `deploy/infrastructure.aws.env.example`, make `SPONSORSHIP_SIGNER_KIND` selectable (default `local`) and
      document a KMS ARN for `SPONSORSHIP_SIGNER_KEY_REF` with `hsm`. Check that the Helm chart passes both
      variables to wallet-api, and document them in `deploy/helm/giano/values.yaml`. Point the chart's wallet-api
      readinessProbe at `/readyz?signer=skip` instead of `/readyz` (design D3, "Readiness on Helm"): add the optional
      `signer=skip` query parameter to `/readyz`, which runs the database and chain checks and leaves out the signer
      check, with tests and the regenerated `openapi.json`. The probe does not call KMS, so it keeps the default
      timeout. Verify: `docker compose config` and `helm template` render the same wallet-api environment as before
      with the defaults, `hsm` with a KMS ARN renders without a private key, and the rendered readinessProbe path is
      `/readyz?signer=skip`; the wallet-api tests show `/readyz?signer=skip` answering 200 while the signer is
      unavailable and 503 when the database or every chain fails.
- [x] 2.11 Run `pnpm lint`, the wallet-api and evm-hsm tests and typechecks, and `node scripts/ci-local.mjs`.
      Verify: all pass, then open PR 1 as a draft with "(G8)" in its title.
      Status: PR 1 is #424. Local CI on its head: 13 of 14 jobs pass. `ci-local-manifest` fails on one test of the
      local CI tool (`systemProbes reads each remote's fetch URL`), because the developer's global git config
      rewrites GitHub HTTPS URLs to SSH. PR 1 does not change that tool. Ticked by the developer's decision.

## 3. wallet-api: the signer in the database (PR 2)

- [x] 3.1 Migration `0019_sponsorship_signer.sql` and `src/db/schema.ts` (design D3): `sponsorship_signer` with one
      row (`id = 1`), `kind`, `key_ref` (set only for `hsm`), `address`, `version`, `updated_at`, `updated_by`, and
      the append-only `sponsorship_signer_history`. Verify: the migration applies on an empty database and on a copy
      of the current schema, and a row with `kind = 'local'` and a `key_ref` is refused.
- [x] 3.2 A signer configuration service (design D3, "Precedence"): the stored row first, then the environment's signer,
      else "not configured", with nothing written at boot; the warning at boot when the environment names another key
      than the row; and a read by primary key. Make `SPONSORSHIP_SIGNER_KEY_REF` optional with `hsm` in `config.ts`,
      still checked as a key ARN when set. Verify: tests for each scenario of "The stored signer comes first, then the
      environment's" that the service decides, including two replicas that start together.
- [x] 3.2a Environments with no admin app (design D3, "In an environment with no admin app, the environment decides"):
      mark in the `reference`, `local-dev` and `local-sepolia` entries of `environments.ts` that the environment chooses
      the signer, with no new variable. In those environments, each replica signs with its environment's signer, and
      never reads or writes the row. Verify: tests for each scenario of "In an environment with no admin app
      the environment chooses the signer", and a test that no other entry of `environments.ts` has the mark.
- [x] 3.3 Resolve the signer once for each sponsorship request (design D3): read the row, take the adapter for its
      key ARN from a cache kept for the process, or the local signer, check that the key's address equals the row's
      address, and use the row's address for `paymasterData.signer` and that signer for the signature (in an
      environment with no admin app, the environment's signer and its address, task 3.2a). Point
      `/readyz` and `GET /v1/platform/chains` at the active signer (the row's, else the environment's), and report "not
      configured" when there is neither. Verify:
      tests for "One sponsorship is signed by the key it names", "Stored local signer without a local key",
      "Production TEE install with a local key", "HSM deployment with no key yet" and "Switch reaches every replica"
      (two apps over one database).
- [x] 3.4 Signer-set check for each chain and row version (design D4): the boot check and the prober use the row's
      address and version at the time of the check, a result applies only to the version it was checked for, and a
      sponsorship request with no value for the row's version on its chain checks `isSigner` itself, with one shared
      check per chain and version. In an environment with no admin app, results are kept for each chain and the
      replica's own address. Keep the ordering rule of PR 1 (a late answer never replaces a newer one). Verify: the PR 1
      tests still pass, and a test for "First request after a switch on another replica" and "Switch back on another
      replica".
- [x] 3.5 Platform routes (design D5): `GET /v1/platform/sponsorship-signer`, `POST .../check`, `PUT` with `If-Match`,
      and `GET .../history` with a `before` cursor, behind the platform-admin session and the per-session rate limit.
      The switch runs the probe and the signer-set checks before its transaction, and checks the version again inside
      it. In an environment with no admin app, the `PUT` is refused with 409. The view gives the previous signer and
      `removableAfter`, from the newest history entry whose `before` address differs from the active address. Verify:
      tests for each scenario of "Platform admins can read the sponsorship signer", "The view says when the previous
      signer can be removed", "Platform admins can check a key before a switch" and "Platform admins can switch the
      sponsorship signer".
- [x] 3.6 Regenerate the OpenAPI document, and document the stored signer in the wallet-api README: the precedence (the row,
      then the environment), that the environment variables do not switch the key once a row exists except in an environment with no admin app, and the
      platform routes. Verify: the generated-code drift check passes, and `grep` finds the routes in the README.
- [x] 3.7 Run `pnpm lint`, the wallet-api tests and typecheck, and `node scripts/ci-local.mjs`. Verify: all pass,
      then open PR 2 as a draft, stacked on PR 1. Done: lint, typecheck and 945 tests passed; local CI: skipped
      (developer's choice); PR 2 is #436, a draft stacked on #424.

## 4. paymaster-admin: the *Sponsorship signer* tab (PR 3)

- [x] 4.1 Add the four routes to the platform API client (`src/lib/platform-api.ts`), with the version sent in
      `If-Match`. Verify: client tests for a switch, a 412 and a 422.
- [x] 4.2 Add `src/platform/SponsorshipSignerTab.tsx` and the tab in the router and the tab bar (design D6): the
      active signer and its health, the registration on each chain with a link to the *Paymaster* tab, the previous
      signer with `removableAfter` and its warning, the check and switch form with a confirmation that names both
      addresses, and the history. Every switch reports its outcome on the page and in the browser console. Verify:
      tests for each scenario of "The console shows and switches the sponsorship signer", and `pnpm -F
      @appliedblockchain/giano-paymaster-admin test` and `typecheck` pass.
- [x] 4.3 Run `pnpm lint` and `node scripts/ci-local.mjs`. Verify: both pass, then open PR 3 as a draft, stacked on
      PR 2. Done: lint, typecheck and 212 tests passed; local CI: skipped (developer's choice); PR 3 is #437, a draft
      stacked on #436.

## 5. Terraform: the key pool and IAM (PR 4)

- [x] 5.1 Add the `task_role_name` output to `modules/aws/ecs-service`. Verify: `terraform validate`.
      Status: `terraform validate` passed in the "fmt + validate" CI check of PR 4 (#439). `terraform` is not
      installed on the developer's machine.
- [ ] 5.2 Add `var.sponsorship_signer_keys` (default 2 for every workspace) and that many KMS keys and aliases for the
      sponsorship signer, with key policies limited to wallet-api's task role, and `prevent_destroy` (design D7). The
      account statement of each key policy lists administration actions only, with no `kms:Sign` or
      `kms:CreateGrant`. It includes, by name (not `kms:Get*`), `kms:GetKeyPolicy`, `kms:GetKeyRotationStatus`,
      `kms:CreateAlias` and `kms:DeleteAlias`, which the Terraform needs to create the aliases and to read the keys in
      a plan, and `kms:GetPublicKey`, so that DevOps can read each key's address for the ceremony record. Verify:
      `terraform validate`, the repository's Terraform CI check, the rendered policy grants `kms:Sign` to wallet-api's
      task role only, `aws kms get-public-key` works for DevOps after the apply on `dev` (if the developer can run
      it), and a second `terraform plan` after the apply
      on `dev` (if the developer can run it) refreshes the keys and aliases with no error and no change.
      Status: done in PR 4, not ticked. `terraform validate` passed in the "fmt + validate" CI check of PR 4 (#439).
      Not run yet: the developer's steps: the apply on `dev`, `aws kms get-public-key` and the second plan.
- [ ] 5.3 Add the task-role policy with `kms:Sign` and `kms:GetPublicKey` on the pool's keys only. Verify: `terraform
      plan` on `dev` (if the developer can run it) shows only new keys, aliases and policies, and no change to the
      wallet-api task definition.
      Status: done in PR 4, not ticked. Not run yet: the developer's plan on `dev`.
- [x] 5.4 Update the comments in `ecs_services.tf` and `specs/INFRASTRUCTURE.md` where they describe the signer kind:
      wallet-api signs with the environment's signer until a platform admin stores one, and the stored signer then
      comes first. Verify: `grep` finds no claim that the environment
      chooses the active key. Open PR 4 as a draft, stacked on PR 3.
      Status: the grep passes for `infra/iac` and `specs/INFRASTRUCTURE.md`: task 6.4 updated §10.4, D15 and R14.
      PR 4 was opened as a draft (#439).

## 6. Docs: runbook and stale names (PR 5)

- [x] 6.1 Write the rotation runbook for the sponsorship signer (spec "The KMS sponsorship signer has a rotation
      runbook"), linked from `docs/key-ceremony.md`: check a pool key in the *Sponsorship signer* tab to get its
      address, register the address on each paymaster in the *Paymaster* tab (`SIGNER_ADMIN_ROLE`), switch, then
      remove the old address after the time the tab gives. A switch never moves an alias and never changes an
      environment variable. Add the rollback: switch back in the tab before rolling the code back to before PR 2.
      Verify: each step names who does it and the console action.
- [x] 6.2 Update the ceremony runbook in `docs/key-ceremony.md` for keys generated inside KMS (spec "A key generated
      inside KMS is a ceremony form"): DevOps creates the key with the Terraform, reads its address with
      `aws kms get-public-key`, and records an ABIP-8 Notion page with the key ARN and the address. Verify: the runbook
      names this form, and the "Runbook lookup" scenario reads true.
- [x] 6.3 Update the key inventory in `docs/key-ceremony.md` for the sponsorship signer: for each workspace, the
      store in use today (Secrets Manager while it signs with a local key), its pool of KMS keys, and the *Sponsorship
      signer* tab as the place that shows the active key. Verify: the "Inventory lookup" scenario reads true for
      every workspace.
- [x] 6.4 Replace `KmsSignerAdapter` and `createKmsSponsorshipSigner` in `specs/PAYMASTER-SPECS.md` with the real
      names, and update `specs/INFRASTRUCTURE.md` D15, §10.4 and R14. Verify: `grep -rn "KmsSignerAdapter\|createKmsSponsorshipSigner" specs docs` finds nothing.
      Also in `specs/INFRASTRUCTURE.md`: the `<service>-task` row of §10.2 names wallet-api's `kms:Sign`, §8.2 names
      the sponsorship signer's pool, and the cost table counts the pool's keys. Giovanni raised these on #439.
- [x] 6.5 Update "Rotate the signing key" in `specs/DEVELOPER-GUIDE.md` (design D3). For a Self-Hosted Deployment, keep
      the environment steps: register the new key on chain, set `SPONSORSHIP_SIGNER_KEY_REF` and roll, then remove the
      old key no earlier than the largest `SPONSORSHIP_VALIDITY_SECONDS` that an old replica used plus one minute after
      the last old replica stopped. Say that wallet-api stores no signer there and always uses the environment's signer.
      For a Hosted Deployment, link
      the runbook of task 6.1 and say that the environment variable does not switch the key. Verify: the section names
      both deployment kinds, and no step tells a Hosted Deployment to change `SPONSORSHIP_SIGNER_KEY_REF`.
- [x] 6.6 Run `pnpm lint` and `node scripts/ci-local.mjs`. Verify: both pass, then open PR 5 as a draft, stacked on
      PR 4.
      Status: both passed (local CI selected lint only, because PR 5 changes docs only). PR 5 is #441.

## Workflow follow-up

- This change was archived on 2026-12-22, in its own PR after the stack merged, with 5.2 and 5.3 not ticked. Their code
  is merged (#439). No record shows that these checks on `dev` ran: the Terraform plan and apply,
  `aws kms get-public-key`, and the second plan with no change.
- Later, not in this change: decide who applies the Terraform (proposal: DevOps), and prove R6 on the `dev`
  workspace by switching it to a pool key in the admin app, with class `testnet`.
- Replace `packages/evm-hsm` with the published `@appliedblockchain/evm-hsm-*` packages once they install.
- Follow-up ticket: an alert on unexpected `kms:Sign` callers.
- Follow-up: restrict KMS key administration on the sponsorship signer keys (`kms:PutKeyPolicy`,
  `kms:ScheduleKeyDeletion`) to named administrator roles. Today the account statement of each key
  policy lets any principal with those IAM permissions rewrite the policy, and so grant itself
  `kms:Sign`, or schedule the key's deletion.
- Follow-up: move sponsorship signing into a task or service without sidecars. Today the Datadog Agent
  and FireLens sidecars share wallet-api's task role, so they can also call `kms:Sign`.
- Follow-up: limit `kms:Sign` on the sponsorship signer keys by network. Neither the key policy's WalletApiSigns
  statement nor the task-role policy has a network condition, so a process that takes the task role's credentials
  can sign from outside AWS. Add a KMS interface VPC endpoint and an `aws:SourceVpce` condition, or an
  `aws:SourceIp` condition on the two NAT EIPs. It is cheapest before a pool key is registered on a paymaster. Giovanni
  raised it on #439.
- Follow-up: rename the term "environment with no admin app" for `reference`, `local-dev` and `local-sepolia`,
  for example to "an environment that chooses its own signer". A `reference` install that sets
  `GIANO_CONSOLE_DOMAIN` does run paymaster-admin, so the term is wrong there. Places: the main specs after the
  archive (`sponsorship-signer`, `platform-console-sponsorship-signer`), wallet-api's 409 switch message
  (`routes/platform-sponsorship-signer.ts`) and config error (`config.ts`), the comments in `environments.ts`,
  `config.ts` and `sponsorship-signer-store.ts`, paymaster-admin's tab text (`lib/sponsorship-signer.ts`,
  `lib/platform-api.ts`), and their tests.
- Follow-up: tasks 5.2 and 5.3 are still open. The developer runs `terraform plan` and `apply` on `dev`. The plan
  shows only new keys, aliases and policies, and no change to wallet-api's task definition. Then the developer runs
  `aws kms get-public-key` on one pool key, and a second plan that shows no change.
- Follow-up: the signer view (the `GET` of wallet-api's platform sponsorship signer route) reads the active signer
  and its health in two reads. A switch between the two reads can show the old signer with the new signer's
  health. Take the health from the same signer that the view read. Copilot raised it on #436 (f8c57a77).
- Follow-up: in paymaster-admin's *Sponsorship signer* tab, the History card offers no way to try again when its
  first read fails. Add a "Try again" button. The history of the *Relay policy* tab has the same gap. Copilot
  raised it on #437 (ff66116b).
- Follow-up: check a minimum for `SPONSORSHIP_VALIDITY_SECONDS` at boot, so that wallet-api refuses to start with a
  too-short validity. This changes the configuration contract, so it is outside G8.
- Follow-up: remove the accepted finding for #437's test value (`sponsorship-signer.test.ts`) from
  `security/accepted-findings.json` once #437 is merged. The entry expires on 2027-01-31.
- Follow-up: the test "systemProbes reads each remote's fetch URL" in `scripts/ci-local.test.mjs` fails on a
  machine whose global git config rewrites GitHub HTTPS URLs to SSH (`url.<ssh>.insteadOf`). Make the test
  independent of the developer's git config.
- The bundler executor keys: Notion ticket G60.
