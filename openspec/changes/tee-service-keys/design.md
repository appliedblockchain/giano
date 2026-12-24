# Design

## Context

See `proposal.md` for the motivation. The current behaviour comes from G61
(`openspec/changes/archive/2026-12-22-sponsorship-signer-self-hosted`):

- The format of `SPONSORSHIP_SIGNER_KEY_REF` gives the kind: a KMS key ARN is `hsm`, a 32-byte hex key is `local`.
- With `GIANO_KEY_CUSTODY=tee`, the environment chooses the signer. A missing key refuses to start, and a switch is refused
  with 409 `environment-chooses-signer`. A KMS key ARN is accepted. G61 left that gap to this change.
- The key check has no TEE rule. In a TEE install, it can call KMS with any key ARN that an admin sends.
- `GIANO_KEY_CUSTODY=tee` is accepted only with `GIANO_ENVIRONMENT=reference`.
- wallet-api cannot check that it runs in a TEE, or where a local key was created. Only the operator can make the claim true.

## Goals / Non-Goals

**Goals:**

- wallet-api never signs with a key outside the TEE when its operator declares a TEE.
- One documented rule says which keys of a TEE install must stay inside the TEE, and which are excluded.

**Non-Goals:**

- Proof that a local key was created inside the TEE.
- A bundler change, or any change to an install outside a TEE.
- A new boot warning for a stored signer that a TEE install ignores. G61 added it.

## Decisions

### D1. Refuse a KMS key at startup, in every class

`config.ts` adds an issue on `SPONSORSHIP_SIGNER_KEY_REF` when sponsorship is enabled, the custody is `tee` and the parsed
kind is `hsm`. The message gives the TEE as the reason, and never contains the value.

The rule does not depend on `GIANO_DEPLOYMENT_CLASS`. The custody claim is the same in `testnet` and in `production`, and
one rule is easier to test before production.

With sponsorship disabled, wallet-api does not read the key, so it does not refuse it. The other checks on this variable work
the same way.

Alternative: log a warning for one release first. Rejected: no existing TEE install uses a KMS key, so nobody needs time to
migrate, and a warning would leave the gap open.

### D2. Refuse the key check for every key

The check route answers the switch's 409 when `store.environmentChooses` is true, before any call to KMS or a chain. Both
routes use one shared error, and its message fits both. The session check and the body validation still come first, as for the
switch.

The check exists only to prepare a switch, and a TEE install refuses every switch. The local key loses nothing: the
view (`GET /v1/platform/sponsorship-signer`) already gives the active key's address, health and registration on each chain.

Alternative: refuse only KMS keys. Rejected: it adds a second rule, for a check that leads to no action.

### D3. The general rule covers the service keys

`docs/key-ceremony.md` states the rule. A service key is a key that a running service of the install signs with.

| Key | Covered | Who enforces it |
|-----|---------|-----------------|
| Sponsorship signer | Yes | wallet-api refuses a KMS key (D1). The operator creates the local key inside the TEE. |
| Bundler executors | Yes | The operator. The bundler accepts only private keys, so it has no KMS key to refuse. |
| The install's own deployer key (`SELF_HOSTED=true`), when the install creates it inside the TEE | Yes | The operator. No running service reads it. |
| Canonical deployer | No | Applied Blockchain holds it, and never gives it to a client. |
| Bootstrap Key / role admin | No | It holds authority over the contracts and stays with its holder outside. |
| Timelock proposer and executor keys | No | They are the real signers of the role admin in production. They stay with their holders outside. |
| Immediate role holders: signer admin, parameter admin, pauser, stake admin, tenant admin, fee collector | No | Each holds authority over the contracts and stays with its holder outside. |
| Paymaster operator | No | No running service signs with it. During provisioning it is also the Bootstrap Key. |
| Platform admins' keys | No | Each admin holds a wallet. |

The table covers every key of the `docs/key-ceremony.md` inventory except the anvil dev keys, which are for local chains and
CI only. An excluded key follows the same rules as outside a TEE: an in-scope production key still needs its ceremony.

A key that the rule covers does not come from an ABIP-8 ceremony, in the `production` class too. The operator creates it
inside the TEE, so there is no DevOps ceremony, clean VM, secret store or ceremony record for it. The specs state this
exception. Every other in-scope key still needs a ceremony, and so does a production bundler executor outside a TEE.

The key rotation of `specs/DEVELOPER-GUIDE.md` ("Rotate the signing key", "With the environment") needs its own steps for a
TEE install. Today it accepts a KMS key ARN, and it runs `verify:authorisation`, which reads the raw private key from the
shell. In a TEE install, the operator creates the new key inside the TEE. The script runs only inside the TEE. Outside it,
the operator checks the registration with the key's public address.

### D4. Three stacked PRs

PR 1 holds only this OpenSpec change. PR 2 holds D1, D2, D3 and the docs. PR 3 disables the form in paymaster-admin, and
archives this change. The specs describe the state after PR 3.

PR 2 is safe to release alone. Until PR 3, the *Check* button still works in a TEE install, and the tab shows wallet-api's
refusal.

## Risks / Trade-offs

- [A TEE install that uses a KMS key does not start after the upgrade] → No such install exists. The release note states the
  refusal, and the message names the variable.
- [An operator sets `GIANO_KEY_CUSTODY=tee` while the environment names a KMS key: wallet-api does not start] → This is
  intended. The runbook already says to put the TEE's key in `SPONSORSHIP_SIGNER_KEY_REF` first.
- [An operator puts a local key created outside the TEE in the variable] → wallet-api cannot detect it. The docs say so.
- [An install runs in a TEE without `GIANO_KEY_CUSTODY=tee`: no rule applies] → The docs already say to set the variable.

## Migration Plan

PR 1 changes no code. Release PR 2, then PR 3, or both together. No data migration. A rollback needs no configuration
change: G61's version accepts every configuration that this version accepts.
