---
"@appliedblockchain/giano-contracts": minor
---

A self-hosted install can switch the sponsorship signer in its own console (G61). The published packages have no code change for this. They are bumped because the packages and the container images share one version, and the images carry the changes below.

- **What changes.** A self-hosted install (`GIANO_ENVIRONMENT=reference`) that runs paymaster-admin (`GIANO_CONSOLE_DOMAIN`) can switch the signer in the _Sponsorship signer_ tab, with no restart. The stored signer comes first. With none stored, the environment's signer signs, as before. An upgrade alone does not change the signer.
- **What also changes.** With `SPONSORSHIP_SIGNER_KIND=hsm` and no `SPONSORSHIP_SIGNER_KEY_REF`, wallet-api now also starts in a self-hosted install. It refuses sponsorship, and `/readyz` answers 503, until a key is set. After the rollout, check that plain `/readyz` answers 200: the Helm readiness probe skips the signer, so it does not show a forgotten key.
- **Before the upgrade, in a TEE:** set `GIANO_KEY_CUSTODY=tee` in every install that runs in a TEE. The environment then still chooses the signer, and a switch is refused. Without it, a platform admin can switch to a key outside the TEE. If you set it after a switch, wallet-api signs with the environment's key again: first register that key on every paymaster.
- **Before the upgrade, in every self-hosted install:** check that `SELECT * FROM sponsorship_signer` returns no row. Earlier versions ignored a row that someone inserted by hand. This version signs with it.
- **Switch only when every replica runs this version.** Older replicas ignore the stored signer.
- **A stored "Local key" still needs the same local key in `SPONSORSHIP_SIGNER_KEY_REF`.** To replace that key, switch to a KMS key first. Otherwise wallet-api refuses sponsorship from the restart until an admin switches to the new local key.
- **Rollback after a switch.** Earlier versions sign with the environment's signer again in a self-hosted install, and do not start with `hsm` and no key. If the environment has a key, switch back to it first and keep it registered on the paymasters. If it has none, first set `SPONSORSHIP_SIGNER_KEY_REF` to the stored KMS key's ARN and `SPONSORSHIP_SIGNER_KIND=hsm`. The stored signer signs again after the next upgrade. Until then, keep it registered on every paymaster and usable by wallet-api: a KMS key with its permissions, or the same local key. See "Roll a Self-Hosted Deployment back" in `docs/SPONSORSHIP-SIGNER-RUNBOOK.md`.
