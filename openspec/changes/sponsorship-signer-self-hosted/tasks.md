# Tasks

Groups 1 to 3 are PR 1. Groups 4 to 6 are PR 2, stacked on PR 1. Push and open each PR only when the developer asks.

## 1. PR 1: wallet-api

- [x] 1.1 Remove `environmentChoosesSigner` from `src/environments.ts` (type, three entries, helper function, comment). In
      `src/app.ts`, set the store's `environmentChooses` from `GIANO_KEY_CUSTODY=tee` (design D1). In `src/config.ts`, make
      the key reference optional with `hsm` outside a TEE (design D3). Update the comments. Verify: config tests show that
      `hsm` with no key starts in `reference` and is refused in a TEE, and that `local` with no key is still refused.
- [x] 1.2 In `src/routes/platform-sponsorship-signer.ts`, make the message of 409 `environment-chooses-signer` give the TEE
      as the reason. Make the store's "no signer" warning name both the console and the environment. Verify: a route test
      for a switch in a TEE install, with nothing stored.
- [x] 1.3 Update the tests that assert the old rule in `test/sponsorship-signer-store.test.ts`,
      `test/sponsorship-signer.test.ts`, `test/platform-sponsorship-signer.test.ts` and `test/kms-signer-adapter.test.ts`.
      Keep the test of a rotation through the environment with no stored signer. Verify: they cover a stored signer in
      `reference` with and without a TEE.
- [x] 1.4 Add route tests for a `reference` install with `GIANO_CONSOLE_DOMAIN` and no TEE: a switch to a KMS key is stored,
      the next sponsorship is signed with it, and a second app instance on the same database uses it. Verify: the tests
      pass, and the generated OpenAPI document does not change.

## 2. PR 1: paymaster-admin

- [x] 2.1 In `src/lib/sponsorship-signer.ts`, `src/lib/platform-api.ts` and `src/platform/SponsorshipSignerTab.tsx`, give the
      TEE as the reason where the text says that the environment runs no admin app. Verify: `git grep -i "no admin app"
      services` finds no text about the signer, and the paymaster-admin tests and typecheck pass.

## 3. PR 1: docs and release note

- [x] 3.1 Update `specs/DEVELOPER-GUIDE.md` ("Rotate the signing key" and the variables table), `PAYMASTER-SPECS.md` (the
      paragraph on Self-Hosted Deployments), `docs/SPONSORSHIP-SIGNER-RUNBOOK.md`, the wallet-api README, and the comments in
      `values.yaml` and `docker-compose.reference.yml`: outside a TEE, with an admin app, switch in the console; with no
      stored signer, the environment still works; in a TEE, the environment chooses. Say that a stored "Local key" still
      needs the same local key in the environment. Add the self-hosted rollbacks to before PR 1 (design, Risks), also for an
      environment with no key. Verify: no text says that a self-hosted environment always chooses the signer.
- [x] 3.2 Add a changeset with the release note: self-hosted installs can switch in the console, the check for a row inserted
      by hand, "switch only when every replica runs this version", "set `GIANO_KEY_CUSTODY=tee` in every TEE install before
      the upgrade", the rule for a stored "Local key", and the rollback note. The changeset names
      `@appliedblockchain/giano-contracts`, as the 9.3.0 signer release did, and never an ignored package such as wallet-api
      (`.changeset/README.md`). Verify: `pnpm changeset status` lists `@appliedblockchain/giano-contracts` for a bump.
- [x] 3.3 Check PR 1 as a whole. Verify: `pnpm lint` passes, and so do the tests and typecheck of wallet-api and
      paymaster-admin.

## 4. PR 2: kind from the key's format

- [x] 4.1 Add one function that parses `SPONSORSHIP_SIGNER_KEY_REF` (design D2) and use it in `src/config.ts` and
      `src/app.ts`. Remove `SPONSORSHIP_SIGNER_KIND` from the schema. Keep the `production` refusal, now on the parsed kind,
      and name `SPONSORSHIP_SIGNER_KEY_REF` in the messages. Verify: tests for a key ARN, a hex key, an empty value, an
      alias ARN, a short hex key and a hex key with no `0x`, that a TEE install starts with a key ARN, and that no error
      message contains the value.
- [x] 4.2 Let the store take "no environment signer", and start with no key outside a TEE (design D3). Verify: tests that
      wallet-api starts with no key in `production` and in `reference`, `/readyz` answers 503, sponsorship is refused with
      `temporarily-unavailable`, a first switch then makes it work, and a TEE install with no key is refused.
- [x] 4.3 In `src/index.ts`, log one warning at boot when `SPONSORSHIP_SIGNER_KIND` has a value. Update the log messages in
      the store that name the variable. Verify: tests for a set, an empty and an unset variable.
- [x] 4.4 Remove the variable from `openapi/generate.ts`, `test/setup.ts` and the other tests that set it, except the test of
      the warning. Verify: the wallet-api tests and typecheck pass, and the generated OpenAPI document does not change.
- [x] 4.5 Update the admin app's texts that name the variable in `src/lib/sponsorship-signer.ts`. Verify: the
      paymaster-admin tests and typecheck pass.

## 5. PR 2: deployment files, docs and release note

- [ ] 5.1 Remove the variable from `docker-compose.{chain,e2e,infrastructure,infrastructure.aws}.yml`,
      `infrastructure.aws.env.example` and `infra/iac/ecs_services.tf`, and update the comments there, in
      `docker-compose.reference.yml`, `values.yaml` and the wallet-api `Dockerfile`. Leave migration 0019 unchanged. Verify:
      `docker compose config` works for each changed compose file, and the Terraform CI check passes.
- [x] 5.2 Update `DEVELOPER-GUIDE.md`, `PAYMASTER-SPECS.md`, `INFRASTRUCTURE.md` (§10.4, the variables table and the
      production steps), `SPONSORSHIP-SIGNER-RUNBOOK.md`, `key-ceremony.md` and the wallet-api README. In the runbook's
      rollback section, say to set the variable again before a rollback to an image that needs it: the kind of the key, or
      `hsm` with no key. Say to check plain `/readyz` after a rollout, because the Helm readiness probe skips the signer.
      Verify: `git grep SPONSORSHIP_SIGNER_KIND` finds only `openspec/`, migration 0019, the changelogs, the rollback notes, the
      warning and its test.
- [x] 5.3 Add a changeset with the release note: the variable is ignored and can be removed, a missing key no longer stops
      the start outside a TEE, "check plain `/readyz` after the rollout", and the rollback note. The changeset names the same
      package as in task 3.2. Verify: `pnpm changeset status` lists that package for a bump.

## 6. PR 2: integration check

- [ ] 6.1 Check PR 2 as a whole. Verify: `pnpm lint` passes, so do the tests and typecheck of wallet-api and
      paymaster-admin, and the E2E suite passes with the changed compose files, locally or on GitHub with the label
      `ci:full`.

## Workflow follow-up

- Archive this change with PR 2.
- One release after PR 2, remove the `SPONSORSHIP_SIGNER_KIND` warning, its test and its scenarios in `sponsorship-signer`.
