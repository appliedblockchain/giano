# Design

Items marked **[review]** are proposals that the developer has not confirmed yet.

## Context

See `proposal.md` for the motivation. The current behaviour comes from `openspec/changes/hsm-signing-keys` (design D3
and D5):

- `environments.ts` marks `reference`, `local-dev` and `local-sepolia` with `environmentChoosesSigner`. The signer store
  then never reads or writes the row, and the switch route answers 409 `environment-chooses-signer`. The mark stays when
  `GIANO_CONSOLE_DOMAIN` gives `reference` a console.
- `config.ts` requires `SPONSORSHIP_SIGNER_KEY_REF` everywhere except for `hsm` where the mark is absent. It accepts a KMS
  key together with `GIANO_KEY_CUSTODY=tee`.
- `config.ts` already refuses a `SPONSORSHIP_SIGNER_KIND` that does not match the format of the key.
- `local-dev` and `local-sepolia` register no platform route, so they never have a stored signer.

## Goals / Non-Goals

**Goals:**

- One precedence rule outside a TEE, with no exception by environment name.
- One explicit rule in a TEE, enforced at startup and in the API.
- One variable names the environment's signer.

**Non-Goals:**

- wallet-api cannot check that it really runs in a TEE. `GIANO_KEY_CUSTODY` stays the operator's statement.
- No migration, and no change to the stored tables, the signer-set check or the KMS adapter.

## Decisions

### D1. Outside a TEE, the stored signer always comes first

The store loses its `environmentChooses` option and always uses the "stored, then environment" path. The mark, its helper
function and the 409 `environment-chooses-signer` are deleted.

Upgrades are safe: only a switch writes the row, and the marked environments refuse every switch today. So no row exists
there, and the environment's key keeps signing.

An install with no console never gets a row, so it can still rotate with its environment. An install that switched and then
removed its console keeps the stored signer. The operator sets the console again to switch.

Alternative: make the mark depend on `GIANO_CONSOLE_DOMAIN`. Rejected. When a stored signer exists, there is no reason to
ignore it, and removing the console would silently change the key that signs.

### D2. In a TEE, only the environment's local key signs

`GIANO_KEY_CUSTODY=tee` replaces the mark as the only condition for "the environment decides". The store takes the custody
as an option.

- **Startup.** With sponsorship enabled, `config.ts` refuses a KMS key and a missing key. With sponsorship off, no key is
  used, so the key is not checked, as today.
- **Stored signer.** Ignored for signing, in `/readyz` and in the view. `logAtBoot` reads the row once, only to warn that it
  is ignored. This can happen when an install moves into a TEE with its old database.
- **Switch.** Refused with 409 `tee-key-custody`, before the version check. The schema still refuses a malformed body first,
  with 400.
- **Check.** Refused in the same way. A check of a KMS key asks a key outside the TEE for a signature, and its result could
  never be used. This was not in the ticket. **[review]**
- **Previous signer.** The view gives none. The history describes stored signers, and none of them signs here.

The TEE rule is in PR 1. Without it, removing the mark would let an admin move a TEE install to a KMS key outside the TEE.

**[review]** A TEE install with a KMS key stops at the upgrade, with no transition period. A warning period would leave the
rule broken for a release. The message says what to set. I know of no TEE install that uses a KMS key, but the repository
cannot prove it, so the release note says it.

Alternative: allow a switch between several local keys inside the TEE. Out of scope: no one asked for it.

### D3. The view gives `keyCustody` instead of `environmentChoosesSigner`

The view field is `keyCustody: "tee" | null`. The admin app derives its text from it.

The two services can run different versions for a short time during a roll. Both mixes are safe, because wallet-api always
decides:

- An old console with a new wallet-api misses the old field and offers the form. In a TEE, wallet-api refuses with a message
  that the console shows.
- A new console with an old wallet-api misses the new field and offers the form. The old wallet-api refuses with its old 409.

### D4. The key's format gives the kind (PR 2)

One function parses `SPONSORSHIP_SIGNER_KEY_REF` into a KMS key, a local key, nothing or "invalid". `config.ts` uses it for
its checks, and `app.ts` uses it to build the environment's signer. The formats are the current ones: `parseKmsKeyArn`, and
`0x` with 64 hex digits. They cannot overlap. An invalid value is never shown, because it could be a private key.

No configuration that starts today changes its meaning: the kind and the format must already agree. The one difference is a
configuration that is refused today, a hex key with `SPONSORSHIP_SIGNER_KIND=hsm`. It now starts with the local key outside
`production`, with the warning below. `production` still refuses it.

**[review]** For one release, a set `SPONSORSHIP_SIGNER_KIND` only logs a warning. Refusing it would stop every install that
sets it today. A later release removes the warning, and the variable is then ignored like any unknown variable.

Alternative: keep the variable as an optional check of the format. Rejected: the developer wants fewer variables, and the
format already gives the answer.

### D5. A missing key does not stop wallet-api outside a TEE

**[review]** With no stored signer and no key, wallet-api starts, refuses sponsorship, answers 503 on `/readyz` and logs a
warning. A platform admin can then set the first key in the console. This already works for `hsm` in Giano's own
environments.

- PR 1 extends it to `hsm` in the marked environments, because the mark is gone. A `local` kind with no key still refuses
  to start.
- PR 2 extends it to every install outside a TEE, because an empty value no longer has a kind.

The cost: a forgotten key is a warning and a failed `/readyz`, not a failed start. An install with no console has no one to
set a key, so the warning names both ways to fix it: the console, or `SPONSORSHIP_SIGNER_KEY_REF` and a restart. The
alternative is to require the key when no console is set. It keeps the early failure, but adds a second condition to the rule.

In a TEE, only the environment can give the key, so a missing key refuses to start.

### D6. How this change relates to `hsm-signing-keys`

`hsm-signing-keys` (G8) adds `sponsorship-signer` and `platform-console-sponsorship-signer`, which this change modifies.
They reach `openspec/specs` when #467 archives it.

- **#467 is merged before this change is archived.** In the other order, `openspec archive` refuses this change, because the
  target specs do not exist.
- **Its files are not edited here.** They describe what G8 shipped, and #467 moves them to the archive. This document
  records that D1 and D2 replace its rule for environments with no admin app (its D3 and D5).
- **The code does not wait.** This change is archived with PR 2, at the end of the stack.

In `production-key-ceremony`, both changes have deltas, but on different requirements, so they do not conflict.

### D7. Two stacked PRs

PR 1 holds this change, D1 to D3 and the `hsm` part of D5. PR 2 holds D4 and the rest of D5. The specs describe the state
after PR 2. PR 1 alone is safe to release: it leaves `SPONSORSHIP_SIGNER_KIND` as it is.

## Risks / Trade-offs

- [A row inserted by hand with SQL in a marked environment starts to sign after the upgrade] → The release note says how to
  check: `SELECT * FROM sponsorship_signer` must return no row before the upgrade.
- [During the roll to PR 1, a self-hosted admin switches while old replicas still run. Those ignore the row] → The release
  note says to switch only when every replica runs the new version. The old key also stays registered until the tab says
  that it can be removed.
- [A rollback to before PR 1 after a switch: `reference` signs with the environment's key again] → The runbook's rollback
  section covers self-hosted installs: switch back to the environment's key first, and keep it registered.
- [A rollback to before PR 2 after `SPONSORSHIP_SIGNER_KIND` was removed: the old image defaults to `local` and refuses a
  KMS key ARN] → The release note says to set the variable again before such a rollback. Giano's workspaces use a local key
  today, so the default fits them.
- [An install that leaves the TEE, with a signer stored earlier, signs with that stored signer again] → The boot log and the
  documentation of `GIANO_KEY_CUSTODY` say so.
- [A self-hosted wallet-api needs AWS credentials to use a KMS key] → The switch's probe fails with the reason before
  anything is stored.

## Migration Plan

1. Release PR 1. No step for an install outside a TEE. A TEE install with a KMS key first sets a local key that it created
   inside the TEE, and registers its address on each paymaster.
2. Release PR 2. Operators remove `SPONSORSHIP_SIGNER_KIND` when it suits them. In `infra/iac`, the removal changes the
   wallet-api task definition, and is safe before or after the image because the value there is `local`, the old default.
3. In a later release, remove the warning.
