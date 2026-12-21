---
"@appliedblockchain/giano-contracts": minor
---

Self-hosted mainnet operations (G62, openspec `self-hosted-mainnet-operations`):

- `deploy:cli core --self-hosted` now marks the chain's deployment record as self-hosted (`"selfHosted": true`), with the signing key as the record's `deployer`. It refuses a record that another deployer wrote, and a record with no deployer that lists a contract away from the key's own addresses and the profile's overrides.
- Every later run that reads a marked record takes the recorded deployer as the chain's canonical deployer, with no flag: `contracts:provision`, `contracts:sponsorship`, `deploy:cli core` reruns and verify-only runs, `deploy:cli upgrade` and `contracts:doctor`. A self-hosted mainnet can now provision, enable sponsorship and upgrade while the mainnet canonical deployer is not configured, and the doctor reports its addresses as deterministic.
- `deploy:cli upgrade` on a self-hosted mainnet signs with the recorded deployer's key. Any other key is still refused. `deploy:cli core` without the flag on a marked record also signs only with the recorded deployer's key: another key is refused before planning.
- A marked record is refused when it names no deployer, when it names a Giano canonical deployer, and during a rehearsal. Every mainnet provisioning rule still applies.
- Records without the field load as before. A record that an earlier release's `core --self-hosted` wrote has no marker: rerun `core --self-hosted` once with the same key to add it. It deploys nothing.
