# Proposal

Ticket: G63.

## Why

A self-hosted install in a TEE (`GIANO_KEY_CUSTODY=tee`) promises that its service keys stay inside the TEE. wallet-api
does not enforce that promise. Since G61 it starts there with a KMS key ARN in `SPONSORSHIP_SIGNER_KEY_REF`, and then
signs with a key outside the TEE. The docs also do not say which keys of the install the promise covers.

## What Changes

PR 1 holds only this OpenSpec change.

PR 2, wallet-api and docs:

- **BREAKING**: with sponsorship enabled and `GIANO_KEY_CUSTODY=tee`, wallet-api refuses to start with a KMS key, in every
  deployment class. No existing TEE install uses a KMS key, so there is no warning release.
- In a TEE install, `POST /v1/platform/sponsorship-signer/check` answers 409 `environment-chooses-signer` for every key, as
  the switch does.
- `docs/key-ceremony.md` gives the general rule. The sponsorship signer and the bundler executor keys of a TEE install are
  created inside the TEE, and never leave it unencrypted. They need no ABIP-8 ceremony.
- `specs/DEVELOPER-GUIDE.md` gives a TEE install its own steps to rotate the sponsorship signer, inside the TEE.

PR 3, paymaster-admin:

- In a TEE install, the form of the *Sponsorship signer* tab is disabled, for the check and for the switch.

Out of scope:

- Several local keys in a TEE that an admin can choose from.
- KMS keys for the bundler executors (G60). If G60 adds them, the bundler must refuse a KMS key in a TEE install.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `sponsorship-signer`: a TEE install refuses to start with a KMS key.
- `platform-console-sponsorship-signer`: the key check is refused in a TEE install, and the console disables the form.
- `production-key-ceremony`: the general rule for the service keys of a TEE install, and their exception from the ceremony.

## Impact

- **wallet-api**: `config.ts`, `routes/platform-sponsorship-signer.ts`, the tests and the README. No migration. The check
  route already declares a 409 response, so the API's format does not change.
- **paymaster-admin** (PR 3): `SponsorshipSignerTab.tsx`, `lib/sponsorship-signer.ts` and their tests.
- **bundler**: no change. It has no KMS support.
- **Docs and deployment files**: `key-ceremony.md`, `SPONSORSHIP-SIGNER-RUNBOOK.md`, `DEVELOPER-GUIDE.md`,
  `PAYMASTER-SPECS.md`, `ARCHITECTURE.md`, `INTEGRATION.md`, `GLOSSARY.md`, and the comments in
  `docker-compose.reference.yml` and `values.yaml`.
- **Installs outside a TEE**: no change.
