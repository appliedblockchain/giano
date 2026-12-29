# Spec Delta

## MODIFIED Requirements

### Requirement: The development team and clients never hold production keys
No repository tool, script, compose file, Helm chart or document SHALL require or instruct a developer or a client
operator to hold an in-scope private key. The canonical deployer keys are out of scope and are held by the
development team. The development team SHALL NOT have read access to the prd secret vault. The documented deployment
paths SHALL NOT put a Canonical Deployer in a client's Kubernetes secret or `.env` file. These are the Helm
`deployer` job, `deploy/docker-compose.*.yml` and the `deploy/contracts` workflows.

#### Scenario: Helm install against an adopted chain
- **WHEN** a client installs the Helm chart with `deployer.enabled=true` against a chain where every contract is
  already deployed
- **THEN** the deployer job verifies the addresses and code, writes the registry entry and succeeds without any
  `CANONICAL_DEPLOYER_PRIVATE_KEY` in the secret

#### Scenario: Helm install against an unadopted chain
- **WHEN** the same install targets a chain where a Giano contract is missing
- **THEN** the job fails, explaining that adopting a chain needs the canonical deployer, which is operated by the
  Applied Blockchain development team, and it does not ask for the key
