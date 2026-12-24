# Rotate the sponsorship signer

The sponsorship signer is the key that wallet-api signs each sponsorship with. Its address must be a
signer on the paymaster of every sponsoring chain. This runbook replaces it with another key, with no
downtime and no redeploy.

It is written for the `infra/iac` workspaces `dev`, `stg` and `prd` (the Hosted Deployment). A
Self-Hosted Deployment (`GIANO_ENVIRONMENT=reference`) that runs its own paymaster-admin
(`GIANO_CONSOLE_DOMAIN`) switches in the same tab: read [Self-Hosted Deployment](#self-hosted-deployment)
first. Two kinds of install rotate with the environment instead, as
[`specs/DEVELOPER-GUIDE.md`](../specs/DEVELOPER-GUIDE.md) ("Rotate the signing key") says:

- a Self-Hosted Deployment with no paymaster-admin and no stored signer;
- a self-hosted TEE install (`GIANO_KEY_CUSTODY=tee`), where the environment always chooses the signer
  and wallet-api refuses to check or switch a key in the tab. It has its own steps there ("In a TEE").

The design is in the OpenSpec change `hsm-signing-keys` (D3, D5 to D7). The key inventory is in
[`key-ceremony.md`](key-ceremony.md#inventory).

## Who does what

| Who | Holds | Does |
|-----|-------|------|
| **DevOps** | AWS access to the workspace | Applies the Terraform that creates the pool of KMS keys, and gives each key's ARN and address. The key policy gives DevOps no `kms:Sign`. But a key administrator can rewrite the key policy (`kms:PutKeyPolicy`) and grant itself `kms:Sign`, so key administration is as trusted as signing. CloudTrail logs each policy change. Restricting key administration to named roles is a follow-up ([`key-ceremony.md`](key-ceremony.md#form-2-a-key-generated-inside-kms)). |
| **Platform admin** | A platform admin session in paymaster-admin | Checks a key and switches the signer in the *Sponsorship signer* tab. |
| **Signer admin** | A wallet with `SIGNER_ADMIN_ROLE` on each paymaster, also on the workspace's platform admin list | Adds and removes signing keys in the *Paymaster* tab. `SIGNER_ADMIN_ROLE` is an immediate role: the timelock does not delay it. In these workspaces paymaster-admin has the platform API, so the console reads nothing until the connected wallet signs in as a platform admin. The session belongs to the wallet that signed in. So the wallet with `SIGNER_ADMIN_ROLE` must also be on the platform admin list. The roles stay separate: one person may hold both, or a platform admin adds the signer admin's address in the *Admins* tab. That address then has a platform admin's powers too. |

## What a switch is, and what it is not

- A switch stores a key ARN in wallet-api's database. Every wallet-api replica signs with the new key
  from its next request. No service restarts.
- A switch never moves a KMS alias. The aliases (`alias/giano-<workspace>-sponsorship-signer-<n>`) are
  names for people. wallet-api accepts a key ARN only, never an alias ARN.
- A switch never changes an environment variable. `SPONSORSHIP_SIGNER_KEY_REF` chooses the signer
  before the first switch only. Its format gives the kind: a KMS key ARN, or a 32-byte hex private key
  (a local key). After the first switch, a change to it does not switch the signer: wallet-api logs a
  warning at boot and keeps the stored signer.
- One exception: while the stored signer is "Local key", wallet-api still takes the local key from
  the environment (`sponsorship-signer-key` in Secrets Manager). If DevOps changes or removes that
  key, or replaces it with a KMS key ARN, the local key no longer matches the stored address, and
  wallet-api refuses every sponsorship. DevOps changes the local key only after the platform admin has
  switched to a KMS key.
- A switch to a key outside the workspace's pool fails at the check: wallet-api's task role may sign
  only with the pool's keys. A new key beyond the pool is a Terraform change and a new ceremony
  record ([`key-ceremony.md`](key-ceremony.md#form-2-a-key-generated-inside-kms)).

## Self-Hosted Deployment

The steps under "Rotate" and "Switch back" apply, with these differences:

- **You do DevOps' part.** There is no Terraform pool of keys. You create the AWS KMS key
  (`ECC_SECG_P256K1`, sign and verify) and give wallet-api's runtime role `kms:Sign` and
  `kms:GetPublicKey` on it. Without them, the check in the tab fails and nothing is stored.
- **Switch only when every replica runs a version that supports it.** wallet-api 9.6.0 and earlier
  ignores the stored signer in a Self-Hosted Deployment, so such a replica keeps signing with the
  environment's key.
- **A stored "Local key" still needs the same local key in the environment**
  (`SPONSORSHIP_SIGNER_KEY_REF`). To replace that key, switch to a KMS key first. Otherwise wallet-api
  refuses every sponsorship from the restart until a platform admin switches to the new local key.
- **Without paymaster-admin, the stored signer stays.** If you stored a signer and then removed
  `GIANO_CONSOLE_DOMAIN`, the stored signer still signs. Set `GIANO_CONSOLE_DOMAIN` again to switch.
- **After each rollout, check that plain `/readyz` answers 200.** With no key in the environment and
  no stored signer, wallet-api starts but refuses every sponsorship. Plain `/readyz` then answers 503.
  The Helm readiness probe does not show it, because it calls `/readyz?signer=skip`. To fix it, set a
  key in the *Sponsorship signer* tab. Without paymaster-admin, set `SPONSORSHIP_SIGNER_KEY_REF` and
  restart wallet-api.
- **In a TEE, set `GIANO_KEY_CUSTODY=tee`.** Without it, a platform admin can switch to a key outside
  the TEE. With it, wallet-api accepts only a local key, and refuses to start with a KMS key. If a
  signer is already stored, read the next section before you set it.

### Set `GIANO_KEY_CUSTODY=tee` after a switch

With this variable, wallet-api ignores the stored signer and signs with the environment's signer from
the restart. If that address is not a signer on a paymaster, sponsorship fails on that chain. So follow
these steps in order:

1. Check that `SPONSORSHIP_SIGNER_KEY_REF` holds the key created inside the TEE. With a KMS key ARN, or
   with no key, wallet-api does not start.
2. Register that key's address on every paymaster (step 3 of "Rotate"), if it is not registered.
3. Set the variable and restart every replica. wallet-api logs a warning that the stored signer is not
   used.
4. Keep the stored signer's address registered for at least 31 minutes after the last old replica
   stops. Then remove it.

## Before you start

1. **DevOps** confirms that the Terraform is applied in the workspace, and gives the platform admin
   the key ARN of the pool key to switch to (`arn:aws:kms:<region>:<account>:key/<key id>`). To find
   it: `aws kms describe-key --key-id alias/giano-<workspace>-sponsorship-signer-<n> --query
   KeyMetadata.Arn --output text`.
2. **DevOps** gives the key's address from its ceremony record. For an in-scope key (production), the
   record is the ABIP-8 Notion page of [`key-ceremony.md`](key-ceremony.md#form-2-a-key-generated-inside-kms).
   Out of scope (`dev`, `stg`), DevOps reads the address as that section says and gives it without a
   record.
3. **Platform admin** opens paymaster-admin, signs in as a platform admin, and opens the *Sponsorship
   signer* tab. Note the active signer: its kind, key ARN and address. This is the signer to switch
   back to if something goes wrong.

## Rotate

1. **Platform admin, *Sponsorship signer* tab, "Switch the signer":** set **Kind** to "KMS key",
   paste the key ARN into **Key ARN**, and select **Check**. wallet-api signs a probe with the key and
   reads each paymaster. The check gives the key's address and, for each chain, whether that address
   is a signer yet.
   - Compare the address with the one DevOps gave. If they differ, stop and tell DevOps.
   - If the check says wallet-api may not use the key, the key is not in the workspace's pool, or the
     Terraform is not applied. Stop and tell DevOps.
2. **Platform admin** sends the address to the signer admin. For an in-scope key, also send the link
   to its ceremony record.
3. **Signer admin, *Paymaster* tab:** for each sponsoring chain, choose the chain's deployment in the
   header, connect the wallet with `SIGNER_ADMIN_ROLE` and sign in with it, enter the address in
   **Add a signing key**, and select **Add signing key**. The new key can sign from the next block.
   The old key stays a signer.
4. **Platform admin, *Sponsorship signer* tab:** select **Check** again. Every chain must show the new
   address as a signer. If a chain does not, go back to step 3 for that chain.
5. **Platform admin** selects **Switch**. The confirmation names the active address and the new
   address. Read both, then confirm.
   - The page reports the outcome. If it says that the outcome is unknown, the signer may already be
     switched: refresh the tab before you switch again.
   - If wallet-api refuses the switch, the page gives its reason, and nothing is switched. A version
     conflict means that another platform admin switched meanwhile: refresh, and start again at step 1.
6. **Platform admin** checks the tab after the switch: the active signer has the new key ARN and
   address, **Health** is "Signs", and every chain shows the address as a signer. The **Previous
   signer** card gives the old address and the time after which it is removable.
7. **Signer admin, *Paymaster* tab:** after the time that the **Previous signer** card gives, for each
   sponsoring chain, select **Remove** next to the old address. Never remove it earlier. An
   authorisation that the old key signed stays valid for up to `SPONSORSHIP_VALIDITY_SECONDS` (at most
   1800 seconds), and a removal fails every such operation that is still in progress. Until that time,
   the card warns "Do not remove the previous signer yet".

The first switch in a workspace replaces the environment's signer: the local key in Secrets Manager
(`sponsorship-signer-key`). The **Previous signer** card gives its address after the switch. Keep
that secret in place: it is the key to switch back to.

## Rollback

### Switch back

Use this when the new key fails after the switch, for example when **Health** shows "Unavailable".

1. **Signer admin** checks, in the *Paymaster* tab of each sponsoring chain, that the previous address
   is still a signer. If it was removed, add it again (step 3 of "Rotate").
2. **Platform admin, *Sponsorship signer* tab:** switch to the previous signer. For a KMS key, set
   **Kind** to "KMS key" and paste its key ARN. For the environment's local key, set **Kind** to
   "Local key". Select **Check**, then **Switch**.
3. **Signer admin** keeps the failed key's address registered until the new **Previous signer** card
   says that it is removable, then removes it (step 7 of "Rotate").

### Roll the code back to before the stored signer

wallet-api before PR 2 of `hsm-signing-keys` (the signer in the database) does not read the stored
signer. It signs with the environment's signer again: the key in `SPONSORSHIP_SIGNER_KEY_REF`. It also
needs `SPONSORSHIP_SIGNER_KIND` ("Roll back to a version that reads `SPONSORSHIP_SIGNER_KIND`" below).
Before the production cutover
([`specs/INFRASTRUCTURE.md`](../specs/INFRASTRUCTURE.md#20-non-goals-and-the-path-to-staging) §20),
that is the local key in Secrets Manager. After the cutover, it is the KMS key whose ARN the
environment sets.

1. **DevOps** confirms the environment's signer, and that the image to roll back to supports it. An
   `hsm` environment needs an image from PR 1 of `hsm-signing-keys` or later, and a key ARN in
   `SPONSORSHIP_SIGNER_KEY_REF`: with sponsorship on, wallet-api before PR 2 does not start without
   one. If either is missing, stop. The rollback would stop sponsorship.
2. **Platform admin** switches to the environment's signer in the *Sponsorship signer* tab, as in
   "Switch back", before anyone rolls the code back. For the local key, set **Kind** to "Local key".
   For a KMS key, set **Kind** to "KMS key" and paste the environment's key ARN.
3. **Signer admin** keeps that signer's address registered on every paymaster.
4. **DevOps** rolls the code back.

If the code is rolled back first, wallet-api signs with the environment's signer at once. If that
address is no longer a signer, every sponsorship fails until the signer admin adds it again.

### Roll back to a version that reads `SPONSORSHIP_SIGNER_KIND`

wallet-api 9.6.0 and earlier takes the kind of the environment's signer from
`SPONSORSHIP_SIGNER_KIND`, with `local` as the default. Later versions ignore it, also when it does not
match the key. So before every rollback, check the value that the wallet-api container will get, even if
you never removed the variable:

- **`SPONSORSHIP_SIGNER_KEY_REF` is a KMS key ARN, or it is empty:** set `SPONSORSHIP_SIGNER_KIND=hsm`.
  With `local` or without the variable, the earlier version does not start.
- **It is a private key:** set `SPONSORSHIP_SIGNER_KIND=local`, or leave the variable unset. The earlier
  version does not start with `hsm` and a private key.

Giano's own deployment files no longer pass the variable to the container. If you roll back only the
image, a value in the `.env` file of `deploy/docker-compose.infrastructure.aws.yml` has no effect. Add
`SPONSORSHIP_SIGNER_KIND` to wallet-api's `environment` in that file, or in `infra/iac/ecs_services.tf`
for ECS.

A Self-Hosted Deployment with no key also needs the next section.

### Roll a Self-Hosted Deployment back to 9.6.0 or earlier

In a Self-Hosted Deployment, wallet-api 9.6.0 and earlier ignores the stored signer and signs with the
environment's signer. With no key, it does not start. If no signer is stored and the environment has a
key, only the check in the previous section is needed. Otherwise, before the rollback:

- **The environment has a key:** switch back to it in the *Sponsorship signer* tab (see "Switch back"),
  and keep its address registered on every paymaster.
- **The environment has no key, and the stored signer is a KMS key:** set `SPONSORSHIP_SIGNER_KEY_REF` to
  that key's ARN and `SPONSORSHIP_SIGNER_KIND=hsm`. Keep that key's address registered. An image before
  9.3.0 cannot sign with a KMS key.
- **The environment has no key, and there is no stored KMS key:** the earlier version has no key to sign
  with, so it does not start. Do one of these:
  - Set `SPONSORSHIP_SIGNER_KEY_REF` to a key that the earlier image supports, with the matching
    `SPONSORSHIP_SIGNER_KIND`, and register its address on every paymaster (step 3 of "Rotate").
  - Set `SPONSORSHIP_ENABLED=false` for the rollback. wallet-api then starts, and sponsors nothing.

The stored signer stays in the database during the rollback. After the next upgrade, wallet-api signs with
it again, whatever key the environment names then. So until that upgrade:

- **Keep the stored signer's address registered on every paymaster**, also if you rotate to another key
  through the environment.
- **If it is a KMS key,** keep the key, and keep `kms:Sign` and `kms:GetPublicKey` on it for wallet-api's
  runtime role.
- **If it is "Local key",** keep that local key in the environment, so do not rotate until the upgrade.

Otherwise sponsorship fails after the upgrade until a platform admin switches in the tab. If you rotated
during the rollback, switch to the new key in the tab after the upgrade. Then remove the old address
(step 7 of "Rotate").

### Roll the Terraform back

The Terraform of PR 4 of `hsm-signing-keys` (`infra/iac/kms.tf`) creates the pool of keys and lets
wallet-api sign with them.

- **Never revert it as it is.** A revert removes the keys and `prevent_destroy` together, so the next
  apply schedules the keys' deletion. A key pending deletion cannot sign, even within the 30-day
  window, and a deleted key loses its address.
- **To stop wallet-api signing with the pool:**
  1. **Platform admin** switches the workspace to a key outside the pool first (see "Switch
     back"). Before the production cutover, "Local key" is such a key. A production-class
     workspace has none: "Local key" is no longer available, and wallet-api may sign with the
     pool's keys only. There, **DevOps** first adds a replacement KMS key outside the pool, with
     its own key policy and task-role grant. This is a Terraform change and a new ceremony record
     ([`key-ceremony.md`](key-ceremony.md#form-2-a-key-generated-inside-kms)). The **signer
     admin** registers its address on every paymaster (step 3 of "Rotate"). The **platform
     admin** then checks it and switches to it (steps 4 to 6 of "Rotate"). Without such a key,
     removing the grants stops sponsorship.
  2. **DevOps** applies a change that keeps the keys and the aliases, and removes both grants: the
     `WalletApiSigns` statement of each key policy, and the task-role policy
     (`aws_iam_role_policy.wallet-api-sponsorship-signer`). Remove both. A key policy statement that
     names the role grants `kms:Sign` by itself, without an IAM policy.
- **To stop managing the keys in Terraform:** DevOps runs `terraform state rm` on the keys and the
  aliases first. The keys then stay in KMS, and the next apply does not schedule their deletion.

The header of `infra/iac/kms.tf` says the same.
