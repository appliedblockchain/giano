# Proposal

Ticket: G61.

## Why

A self-hosted install (`GIANO_ENVIRONMENT=reference`) can run its own admin app since PR #382, but wallet-api still
refuses to switch the sponsorship signer there. So a change of signer needs an infra change and a restart, which is what
G8 meant to remove. The refusal comes from a flag, `environmentChoosesSigner`, that assumes `reference` has no admin app.

## What Changes

PR 1, the fix:

- Remove the `environmentChoosesSigner` flag from `environments.ts`. The signer stored in the database signs; with none
  stored, the environment's signer signs. A self-hosted admin app can then switch the signer.
- A TEE install (`GIANO_KEY_CUSTODY=tee`) keeps today's behaviour: its environment chooses the signer, and a switch is
  refused.

PR 2, the cleanup:

- Remove `SPONSORSHIP_SIGNER_KIND`. The format of `SPONSORSHIP_SIGNER_KEY_REF` gives the kind: a KMS key ARN is `hsm`, a
  32-byte hex key is `local`, and any other non-empty value refuses to start. This also applies in a TEE install, which then
  starts with a KMS key ARN whatever the variable said. G63 closes this gap.
- For one release, wallet-api ignores `SPONSORSHIP_SIGNER_KIND` and logs a warning when it is set. A later
  release removes the warning.
- Outside a TEE, with no stored signer and no `SPONSORSHIP_SIGNER_KEY_REF`, wallet-api starts, refuses
  sponsorship and logs a warning.

Unchanged: a `production` deployment outside a TEE still refuses a local key.

Out of scope: new rules for the keys of a TEE install (G63), and KMS keys for the bundler executors (G60).

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `sponsorship-signer`: the stored signer comes first in every install outside a TEE, and the key's format gives the
  signer kind.
- `platform-console-sponsorship-signer`: a switch works in a self-hosted install outside a TEE.
- `production-key-ceremony`: the local-key rules no longer name `SPONSORSHIP_SIGNER_KIND`.

## Impact

- **wallet-api**: `environments.ts`, `config.ts`, `app.ts`, `index.ts`, `services/sponsorship-signer-store.ts`,
  `routes/platform-sponsorship-signer.ts`, the tests and the README. No migration, and no change to the API's format.
- **paymaster-admin**: the *Sponsorship signer* tab's text.
- **Deployment files**: the Helm values, the compose files, `infrastructure.aws.env.example` and
  `infra/iac/ecs_services.tf` (PR 2 removes one variable from the wallet-api task definition).
- **Docs**: `DEVELOPER-GUIDE.md`, `PAYMASTER-SPECS.md`, `INFRASTRUCTURE.md`, `SPONSORSHIP-SIGNER-RUNBOOK.md` and
  `key-ceremony.md`.
- **Existing self-hosted installs**: an upgrade does not change the signer. Only a switch writes the stored signer, and
  `reference` refuses every switch today. The exception is a row that someone inserted by hand with SQL. An install that
  runs in a TEE must set `GIANO_KEY_CUSTODY=tee` before the upgrade, or its admins can switch the signer.
