# Tasks

Groups 1 to 4 are PR 1. Groups 5 to 7 are PR 2, stacked on PR 1. Push and open each PR only when the developer asks.

## 1. PR 1: wallet-api signer rule

- [ ] 1.1 Remove `environmentChoosesSigner` from `src/environments.ts` (type, three entries, helper function, comment).
      In `src/config.ts`, make the key reference optional with `hsm` in every environment outside a TEE (design D5), and
      update the comments. Verify: config tests show that `hsm` with no key starts in `reference` and `local-dev`, and that
      `local` with no key is still refused.
- [ ] 1.2 In `src/config.ts`, with sponsorship enabled and `GIANO_KEY_CUSTODY=tee`, refuse a KMS key and a missing key, with
      the TEE as the reason (design D2). Verify: a config test for each, for a local key that is accepted, and for a KMS key
      in a TEE install with sponsorship off, which starts.
- [ ] 1.3 In `src/services/sponsorship-signer-store.ts` and `src/app.ts`, replace `environmentChooses` with the key custody:
      outside a TEE, always the stored signer and then the environment's; in a TEE, only the environment's. In a TEE,
      `logAtBoot` warns when a row exists. Make the "no signer" warning name both the console and the environment. Verify:
      store tests for every scenario of "The stored signer comes first, then the environment's" and "A TEE install signs
      only with its environment's local key", with a stored row in both cases.
- [ ] 1.4 Replace the tests that assert the old rule in `test/sponsorship-signer-store.test.ts`,
      `test/sponsorship-signer.test.ts`, `test/platform-sponsorship-signer.test.ts` and `test/kms-signer-adapter.test.ts`.
      Keep the test of a rotation through the environment with no stored signer. Verify: `git grep environmentChooses
      services/wallet-api/src services/wallet-api/test` finds only the view field that task 2.1 replaces, and the
      wallet-api tests and typecheck pass.

## 2. PR 1: platform API

- [ ] 2.1 In `src/routes/platform-sponsorship-signer.ts`, replace the view field with `keyCustody` (`"tee"` or null), give no
      previous signer in a TEE, and refuse the switch and the check there with 409 `tee-key-custody` (design D2, D3).
      Remove `environment-chooses-signer`. Verify: route tests in a TEE install for a KMS and a local switch, a KMS and a
      local check, no call to the KMS adapter, nothing stored, and the view with a row stored earlier.
- [ ] 2.2 Add route tests for a `reference` install with `GIANO_CONSOLE_DOMAIN` and no TEE: a switch to a KMS key is stored,
      the next sponsorship is signed with it, and a second app instance on the same database uses it. Verify: the tests pass.
- [ ] 2.3 Regenerate `openapi/openapi.json`. Verify: the generated-code drift check passes, and the document has
      `keyCustody` and no `environmentChoosesSigner`.

## 3. PR 1: paymaster-admin

- [ ] 3.1 Replace the field in `src/lib/platform-api.ts`. In `src/lib/sponsorship-signer.ts`, give the TEE as the reason in
      `signerStatus` and `switchBlocker`, and add a reason that also blocks the check. In
      `src/platform/SponsorshipSignerTab.tsx`, show it and disable the check and the switch. Verify: unit tests for a TEE
      view and for an environment signer outside a TEE, `git grep environmentChooses services` finds nothing, and the
      paymaster-admin tests and typecheck pass.

## 4. PR 1: docs and release note

- [ ] 4.1 Update the self-hosted parts of `specs/DEVELOPER-GUIDE.md` ("Rotate the signing key" and the variables table) and
      `docs/SPONSORSHIP-SIGNER-RUNBOOK.md`: outside a TEE, with an admin app, switch in the console; with no stored signer,
      the environment still works; in a TEE, change the key inside it and restart. Add the self-hosted rollback (design,
      Risks). Verify: no text says that a self-hosted environment always chooses the signer.
- [ ] 4.2 State the TEE key rule in the `GIANO_KEY_CUSTODY` documentation: `DEVELOPER-GUIDE.md`, `PAYMASTER-SPECS.md` §9.1
      and its table, `docs/key-ceremony.md`, the wallet-api README and `docker-compose.reference.yml`. Say that it includes
      the bundler executor keys, and that a stored signer applies again when the install leaves the TEE. Verify: each file
      says that a KMS key is refused.
- [ ] 4.3 Update the other text on the old rule: the wallet-api README ("Sponsorship signer"), `PAYMASTER-SPECS.md` (the
      paragraph on Self-Hosted Deployments), and the comments in `values.yaml` and `docker-compose.reference.yml`. Verify:
      `git grep -n "environmentChoosesSigner\|environment-chooses-signer"` finds only files under `openspec/changes`.
- [ ] 4.4 Add a changeset with the release note, as G8 did for 9.3.0: self-hosted installs can switch in the console, a TEE
      install with a KMS key no longer starts, the check for a row inserted by hand, and "switch only when every replica
      runs this version". Verify: `pnpm changeset status` passes.
- [ ] 4.5 Check PR 1 as a whole. Verify: `pnpm lint` passes, and so do the tests and typecheck of wallet-api and
      paymaster-admin.

## 5. PR 2: kind from the key's format

- [ ] 5.1 Add one function that parses `SPONSORSHIP_SIGNER_KEY_REF` (design D4) and use it in `src/config.ts` and
      `src/app.ts`. Remove `SPONSORSHIP_SIGNER_KIND` from the schema. Keep the `production` refusal and the TEE rules, now
      on the parsed kind, and name `SPONSORSHIP_SIGNER_KEY_REF` in their messages. Verify: tests for a key ARN, a hex key, an
      empty value, an alias ARN, a short hex key and a hex key with no `0x`, and that no error message contains the value.
- [ ] 5.2 Let the store take "no environment signer", and start with no key outside a TEE (design D5). Verify: tests that
      wallet-api starts with no key in `production` and in `reference`, `/readyz` answers 503, sponsorship is refused with
      `temporarily-unavailable`, a first switch then makes it work, and a TEE install with no key is refused.
- [ ] 5.3 In `src/index.ts`, log one warning at boot when `SPONSORSHIP_SIGNER_KIND` has a value. Update the log messages in
      the store that name the variable. Verify: tests for a set, an empty and an unset variable.
- [ ] 5.4 Remove the variable from `openapi/generate.ts`, `test/setup.ts` and the other tests that set it, except the test of
      the warning. Verify: the wallet-api tests and typecheck pass, and the generated OpenAPI document does not change.
- [ ] 5.5 Update the admin app's texts that name the variable in `src/lib/sponsorship-signer.ts`. Verify: the
      paymaster-admin tests and typecheck pass.

## 6. PR 2: deployment files, docs and release note

- [ ] 6.1 Remove the variable from `docker-compose.{chain,e2e,infrastructure,infrastructure.aws}.yml`,
      `infrastructure.aws.env.example` and `infra/iac/ecs_services.tf`, and update the comments there, in
      `docker-compose.reference.yml`, `values.yaml` and the wallet-api `Dockerfile`. Leave migration 0019 unchanged. Verify:
      `docker compose config` works for each changed compose file, and the Terraform CI check passes.
- [ ] 6.2 Update `DEVELOPER-GUIDE.md`, `PAYMASTER-SPECS.md`, `INFRASTRUCTURE.md` (§10.4, the variables table and the
      production steps), `SPONSORSHIP-SIGNER-RUNBOOK.md`, `key-ceremony.md` and the wallet-api README. In the runbook's
      rollback section, say to set the variable again before a rollback to an image that needs it. Verify:
      `git grep SPONSORSHIP_SIGNER_KIND` finds only `openspec/`, migration 0019, the changelogs, the rollback notes, the
      warning and its test.
- [ ] 6.3 Add a changeset with the release note: the variable is ignored and can be removed, a missing key no longer stops
      the start outside a TEE, and the rollback note. Verify: `pnpm changeset status` passes.

## 7. PR 2: integration check

- [ ] 7.1 Check PR 2 as a whole. Verify: `pnpm lint` passes, so do the tests and typecheck of wallet-api and
      paymaster-admin, and the E2E suite passes with the changed compose files, locally or on GitHub with the label
      `ci:full`.

## Workflow follow-up

- Merge #467, which archives `hsm-signing-keys`, before this change is archived (design D6).
- Archive this change with PR 2.
- One release after PR 2, remove the `SPONSORSHIP_SIGNER_KIND` warning, its test and its scenarios in `sponsorship-signer`.
- Tell the G60 work about the TEE key rule in `production-key-ceremony`: KMS keys for the bundler must be refused in a TEE.
