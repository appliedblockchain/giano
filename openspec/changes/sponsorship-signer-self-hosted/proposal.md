# Proposal

Ticket: G61. Items marked **[review]** are proposals that the developer has not confirmed yet.

## Why

A self-hosted install (`GIANO_ENVIRONMENT=reference`) can run its own admin app since PR #382, but wallet-api still
refuses to switch the sponsorship signer there. So a change of signer needs an infra change and a restart, which is what
G8 meant to remove. The refusal comes from a flag, `environmentChoosesSigner`, that assumes `reference` has no admin app.

The flag also hides a rule that nothing enforces today: in a TEE install, every key must stay inside the TEE.

## What Changes

PR 1, the fix:

- Remove `environmentChoosesSigner`. Every install outside a TEE follows one rule: the signer stored in the database
  signs; with none stored, the environment's signer signs. A self-hosted admin app can then switch the signer.
- With `GIANO_KEY_CUSTODY=tee`, wallet-api always signs with the `local` key from its environment. It ignores a stored
  signer, and refuses a switch or a key check from the admin app, giving the TEE as the reason.
- **BREAKING** With `GIANO_KEY_CUSTODY=tee`, wallet-api refuses to start with a KMS key. **[review]** This applies
  immediately after the upgrade, with no transition period.
- State the general rule: every service key of a TEE install stays inside the TEE.
- In the platform API's signer view, `keyCustody` replaces `environmentChoosesSigner`. The admin app shows the TEE as the
  reason when a switch is not possible.

PR 2, the cleanup:

- Remove `SPONSORSHIP_SIGNER_KIND`. The format of `SPONSORSHIP_SIGNER_KEY_REF` gives the kind: a KMS key ARN is `hsm`, a
  32-byte hex key is `local`, and any other non-empty value refuses to start.
- **[review]** For one release, wallet-api ignores `SPONSORSHIP_SIGNER_KIND` and logs a warning when it is set. A later
  release removes the warning.
- **[review]** Outside a TEE, with no stored signer and no `SPONSORSHIP_SIGNER_KEY_REF`, wallet-api starts, refuses
  sponsorship and logs a warning. In a TEE, a missing key still refuses to start when sponsorship is enabled.

Unchanged: a `production` deployment outside a TEE still refuses a local key.

Out of scope: KMS keys for the bundler executors (G60), and several local keys in a TEE that an admin can choose from.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

`openspec/specs` does not hold the first two yet. #467 adds them when it archives `hsm-signing-keys`, so it must be merged
before this change is archived (design D6).

- `sponsorship-signer`: one precedence rule for every install outside a TEE, the TEE exception, and the signer kind from
  the key's format.
- `platform-console-sponsorship-signer`: a switch works in a self-hosted install, and is refused in a TEE install.
- `production-key-ceremony`: every service key of a TEE install stays inside the TEE, and the existing local-key rules no
  longer name `SPONSORSHIP_SIGNER_KIND`.

## Impact

- **wallet-api**: `environments.ts`, `config.ts`, `app.ts`, `index.ts`, `services/sponsorship-signer-store.ts`,
  `routes/platform-sponsorship-signer.ts`, the generated OpenAPI document, the tests and the README. No migration.
- **paymaster-admin**: the *Sponsorship signer* tab's text and its view type.
- **Deployment files**: the Helm values, the compose files, `infrastructure.aws.env.example` and
  `infra/iac/ecs_services.tf` (PR 2 removes one variable from the wallet-api task definition).
- **Docs**: `DEVELOPER-GUIDE.md`, `PAYMASTER-SPECS.md`, `INFRASTRUCTURE.md`, `SPONSORSHIP-SIGNER-RUNBOOK.md` and
  `key-ceremony.md`.
- **Existing self-hosted installs**: an upgrade does not change the signer. Only a switch writes the stored signer, and
  `reference` refuses every switch today. The exception is a row that someone inserted by hand with SQL.
- **bundler**: no change. It has no KMS support.
