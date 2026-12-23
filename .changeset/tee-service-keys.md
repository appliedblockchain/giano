---
"@appliedblockchain/giano-contracts": minor
---

wallet-api keeps the sponsorship signer of a self-hosted TEE install inside the TEE (G63). The published packages have no code change for this. They are bumped because the packages and the container images share one version, and the images carry the changes below.

- **A KMS key now stops the start in a TEE.** With `GIANO_KEY_CUSTODY=tee` and `SPONSORSHIP_ENABLED=true`, wallet-api refuses to start when `SPONSORSHIP_SIGNER_KEY_REF` is a KMS key ARN, in every deployment class, because that key is outside the TEE. Before the upgrade, check that the variable holds the private key created inside the TEE. Installs outside a TEE do not change.
- **No key check in a TEE.** `POST /v1/platform/sponsorship-signer/check` answers 409 `environment-chooses-signer` for every key, as a switch already does.
- **Docs.** `docs/key-ceremony.md` says which keys of a self-hosted TEE install to create inside the TEE. `specs/DEVELOPER-GUIDE.md` ("Rotate the signing key") gives such an install its own steps.
