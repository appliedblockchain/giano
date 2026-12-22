# Design

## Context

See `proposal.md` for the motivation. The current behaviour comes from `openspec/changes/hsm-signing-keys` (design D3
and D5):

- `environments.ts` marks `reference`, `local-dev` and `local-sepolia` with `environmentChoosesSigner`. The signer store
  then never reads or writes the row, and the switch route answers 409 `environment-chooses-signer`. The mark stays when
  `GIANO_CONSOLE_DOMAIN` gives `reference` a console.
- `config.ts` requires `SPONSORSHIP_SIGNER_KEY_REF` everywhere except for `hsm` where the mark is absent.
- `config.ts` already refuses a `SPONSORSHIP_SIGNER_KIND` that does not match the format of the key.
- `GIANO_KEY_CUSTODY=tee` is accepted only in `reference`. So today the mark also stops a TEE install from switching.
- `local-dev` and `local-sepolia` register no platform route, so they never have a stored signer.

## Goals / Non-Goals

**Goals:**

- A self-hosted install outside a TEE can switch its signer in its admin app.
- A TEE install behaves as it does today, with one exception after PR 2: it also starts with a KMS key ARN when
  `SPONSORSHIP_SIGNER_KIND` is `local` or unset (D2, Risks).
- One variable names the environment's signer.

**Non-Goals:**

- New rules for a TEE install, such as the refusal of a KMS key at startup (G63).
- No migration, and no change to the stored tables, the signer-set check or the KMS adapter.

## Decisions

### D1. The TEE, not the environment's name, decides whether the environment chooses

The mark and its helper function are deleted from `environments.ts`. `app.ts` sets the store's existing option
`environmentChooses` from `GIANO_KEY_CUSTODY=tee`. The store, the 409 `environment-chooses-signer` and the view field
`environmentChoosesSigner` keep their form. Only the texts change: they give the TEE as the reason, not a missing admin
app. This replaces the rule of `hsm-signing-keys` (G8) for environments with no admin app.

The TEE condition must be in this change. Without it, removing the mark would let an admin move a TEE install to a KMS key
outside the TEE.

An upgrade does not change the key that signs: only a switch writes the row, and the marked environments refuse every
switch today. So no row exists there, and the environment's key keeps signing. An install that runs in a TEE without
`GIANO_KEY_CUSTODY=tee` loses its protection against a switch (see Risks).

An install with no console never gets a row, so it can still rotate with its environment. An install that switched and then
removed its console keeps the stored signer. The operator sets the console again to switch.

A stored local signer still takes its key from the environment. If the operator changes or removes that key, its address no
longer matches the stored one, and wallet-api refuses sponsorship until an admin switches. This is the rule of the other
environments today, and it is new for self-hosted installs. The docs and the release note give it.

Alternative: make the mark depend on `GIANO_CONSOLE_DOMAIN`. Rejected. When a stored signer exists, there is no reason to
ignore it, and removing the console would silently change the key that signs.

### D2. The key's format gives the kind (PR 2)

One function parses `SPONSORSHIP_SIGNER_KEY_REF` into a KMS key, a local key, nothing or "invalid". `config.ts` uses it for
its checks, and `app.ts` uses it to build the environment's signer. The formats are the current ones: `parseKmsKeyArn`, and
`0x` with 64 hex digits. They cannot overlap. An invalid value is never shown, because it could be a private key.

No configuration that starts today changes its meaning: the kind and the format must already agree. Two configurations that
are refused today now start. When the variable is set, they log the warning below:

- A hex key with `SPONSORSHIP_SIGNER_KIND=hsm` starts with the local key. `production` outside a TEE still refuses it.
- A KMS key ARN with `SPONSORSHIP_SIGNER_KIND=local`, or with the variable unset (the default is `local`), starts with the
  KMS key. This is also true in a TEE install, where the KMS key is outside the TEE.

For one release, a set `SPONSORSHIP_SIGNER_KIND` only logs a warning. When it says another kind than the key's format, the
warning also names both kinds and the key that is the environment's signer, because one of the two may be a mistake. It never
shows the key. Refusing the variable would stop every install that sets it today. A later release removes the warning, and
the variable is then ignored like any unknown variable.

Alternative: keep the variable as an optional check of the format. Rejected: the developer wants fewer variables, and the
format already gives the answer.

### D3. A missing key does not stop wallet-api outside a TEE

This follows from D1 and D2. Today, `hsm` with no key starts where an admin app can set the key, and `local` with no key
refuses to start.

- PR 1 allows `hsm` with no key in the environments that had the mark. `local` with no key still refuses to start.
- PR 2 allows it in every install outside a TEE. Without `SPONSORSHIP_SIGNER_KIND`, an empty value has no kind,
  so wallet-api cannot tell the two cases apart. It starts, refuses sponsorship, answers 503 on `/readyz` and logs a
  warning.

The cost: a forgotten key is a warning and a failed `/readyz`, not a failed start. The Helm readiness probe does not see it,
because it calls `/readyz?signer=skip`. So a rollout with a forgotten key completes, and the new pods refuse all sponsorship.
Today, with `local`, the new pods do not start, and the old pods keep serving. The warning names both ways to fix it: the
console, or `SPONSORSHIP_SIGNER_KEY_REF` and a restart. The alternative is to require the key when no console is set. It
keeps the early failure, but adds a second condition to the rule.

In a TEE, only the environment can give the key, so a missing key still refuses to start.

### D4. Two stacked PRs

PR 1 holds D1 and the `hsm` part of D3. PR 2 holds D2 and the rest of D3. The specs describe the state after PR 2. PR 1
alone is safe to release: it leaves `SPONSORSHIP_SIGNER_KIND` as it is.

## Risks / Trade-offs

- [A row inserted by hand with SQL in a marked environment starts to sign after the upgrade] → The release note says how to
  check: `SELECT * FROM sponsorship_signer` must return no row before the upgrade.
- [During the roll to PR 1, a self-hosted admin switches while old replicas still run. Those ignore the row] → The release
  note says to switch only when every replica runs the new version. The old key also stays registered until the tab says
  that it can be removed.
- [An install runs in a TEE without `GIANO_KEY_CUSTODY=tee`. Only a local key in the `production` class needs the variable
  today, so a `testnet` install can run without it. After PR 1, an admin can switch it to a KMS key outside the TEE] → The
  release note says to set `GIANO_KEY_CUSTODY=tee` in every TEE install before the upgrade.
- [An operator changes the local key in the environment while the stored signer is "Local key": wallet-api refuses all
  sponsorship] → The docs and the release note say to switch to a KMS key first. Otherwise sponsorship is refused from the
  restart until an admin switches to the new local key in the console.
- [After PR 2, a rollout with a forgotten key completes, and all sponsorship is refused] → The docs and the release note say
  to check after a rollout that plain `/readyz` answers 200.
- [After PR 2, a TEE install whose configuration says `SPONSORSHIP_SIGNER_KIND=local` starts with a KMS key ARN, and signs
  with a key outside the TEE. Today it refuses to start] → Accepted until G63, which adds the key rules of a TEE install. The
  added risk is small: who controls `SPONSORSHIP_SIGNER_KEY_REF` can already supply another local key today, and a sponsorship
  is valid only when a signer admin registered the key's address on the paymaster.
- [A rollback to before PR 1 after a switch: `reference` signs with the environment's key again, and does not start when the
  environment has no key] → The runbook's rollback section covers self-hosted installs. When the environment has a key,
  switch back to it first, and keep it registered. When it has none, first set `SPONSORSHIP_SIGNER_KEY_REF` to the stored
  KMS key's ARN and `SPONSORSHIP_SIGNER_KIND=hsm`.
- [After that rollback, the old version ignores the stored signer, but the row stays. If it is "Local key" and the operator
  then changes the local key, the next upgrade refuses all sponsorship] → The runbook says to keep that local key until the
  next upgrade, or to switch in the console right after it.
- [The same happens with a stored KMS key: after the next upgrade it signs again, also when the operator rotated through the
  environment meanwhile and removed it from the paymasters] → The runbook says to keep the stored key registered and usable
  until the next upgrade, and then to switch in the console.
- [An operator sets `GIANO_KEY_CUSTODY=tee` after a switch: the environment's key signs from the restart, and may no longer be
  registered on the paymasters] → The runbook says to register it first. wallet-api logs a warning at boot when a stored
  signer is not used because of the TEE.
- [A rollback to before PR 2 after `SPONSORSHIP_SIGNER_KIND` was removed: the old image defaults to `local`, and refuses a
  KMS key ARN or an empty value] → The release note says to set the variable again before such a rollback: the kind of the
  key, or `hsm` when the environment has no key. A rollback to before PR 1 also needs a key in `reference`, as above. Giano's
  workspaces use a local key today, so the default fits them.
- [A self-hosted wallet-api needs AWS credentials to use a KMS key] → The switch's probe fails with the reason before
  anything is stored.

## Migration Plan

1. Release PR 1. Operators of an install in a TEE set `GIANO_KEY_CUSTODY=tee` before the upgrade, if it is not set. Other
   operators only check for a row inserted by hand (see Risks).
2. Release PR 2. Operators check plain `/readyz` after the rollout, and remove `SPONSORSHIP_SIGNER_KIND` when it suits them.
   In `infra/iac`, the removal changes the wallet-api task definition, and is safe before or after the image because the
   value there is `local`, the old default.
3. In a later release, remove the warning.
