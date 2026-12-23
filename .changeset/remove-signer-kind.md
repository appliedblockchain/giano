---
"@appliedblockchain/giano-contracts": minor
---

wallet-api no longer needs `SPONSORSHIP_SIGNER_KIND` (G61). The published packages have no code change for this. They are bumped because the packages and the container images share one version, and the images carry the changes below.

- **What changes.** The format of `SPONSORSHIP_SIGNER_KEY_REF` gives the kind of the signer: an AWS KMS key ARN, or a 32-byte hex private key. wallet-api ignores `SPONSORSHIP_SIGNER_KIND` and logs a warning at boot while it is set. When it says another kind than the key's format, the warning names both: check that the key is the one you want. You can remove it after every replica runs this version. An upgrade alone does not change the signer.
- **A missing key no longer stops wallet-api outside a TEE.** With no key and no stored signer, wallet-api starts, logs a warning, refuses sponsorship and answers 503 on `/readyz`. Set a key in the console (_Sponsorship signer_), or set `SPONSORSHIP_SIGNER_KEY_REF` and restart. In a TEE (`GIANO_KEY_CUSTODY=tee`), wallet-api still refuses to start with no key.
- **After the rollout, check that plain `/readyz` answers 200.** The Helm readiness probe skips the signer, so it does not show a forgotten key.
- **In a TEE,** check that `SPONSORSHIP_SIGNER_KEY_REF` is the key inside the TEE. A KMS key ARN is now accepted there without `SPONSORSHIP_SIGNER_KIND=hsm`, and that key is outside the TEE.
- **Rollback.** Earlier versions read `SPONSORSHIP_SIGNER_KIND`, with `local` as the default, and do not start when it does not match the key. Before every rollback, check the value that the wallet-api container will get, even if you never removed the variable. It must be `hsm` when the key is a KMS key ARN or there is no key, and `local` or unset when the key is a private key. A self-hosted install with no key and no stored KMS key must first set a key, or turn sponsorship off. See "Roll back to a version that reads `SPONSORSHIP_SIGNER_KIND`" in `docs/SPONSORSHIP-SIGNER-RUNBOOK.md`.
