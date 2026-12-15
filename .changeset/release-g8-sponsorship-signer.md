---
"@appliedblockchain/giano-contracts": minor
---

Release for the G8 sponsorship signer. The published packages have no code change since 9.2.0. They are bumped because the seven packages and the container images share one version, and the `v9.3.0` images carry the changes below.

- **All deployments.** wallet-api can sign sponsorships with an AWS KMS key: set `SPONSORSHIP_SIGNER_KIND=hsm` and `SPONSORSHIP_SIGNER_KEY_REF` to the key ARN. Migration `0019_sponsorship_signer` adds the tables for the stored signer. It runs in the `init` step, like every migration.
- **Self-hosted deployments** choose the signer with those environment variables, as before. Nothing else changes for them.
- **Hosted deployments**, which run paymaster-admin, can switch the signer in its new *Sponsorship signer* tab, with no redeploy. wallet-api stores the active signer in the database: its kind, its address and, for a KMS key, the key ARN. The database never holds a private key. After the first switch, the environment variables no longer choose the signer.
- **Hosted infrastructure.** The KMS key pool for the signer is new in Terraform. It needs a `terraform apply`. An image upgrade alone does not create it.
