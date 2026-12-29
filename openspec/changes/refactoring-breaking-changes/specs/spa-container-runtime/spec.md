# Spec Delta

## MODIFIED Requirements

### Requirement: Start-up configuration from the environment
At start, each SPA image SHALL render its browser configuration and its nginx server configuration from `GIANO_*`
environment variables. Each image SHALL accept its chain document as the only description of its chains:
- wallet-web renders `/config.json`. It requires `GIANO_CHAINS` and `GIANO_WALLET_API_UPSTREAM`.
- paymaster-admin renders `/config.json`. It requires `GIANO_DEPLOYMENTS`, and publishes only the allow-listed
  descriptor fields.
- giano-example renders `/config.js`, according to the `demo-deployment` capability.

A missing required variable SHALL stop the container with a non-zero exit and a message that names the variable. A
removed single-chain variable that is still set SHALL stop the container the same way, with a message that names the
variable and the document field that replaces it. For wallet-web these are `GIANO_CHAIN_ID`, `GIANO_RPC_URL`,
`GIANO_BUNDLER_URL`, `GIANO_FACTORY_ADDRESS`, `GIANO_PAYMASTER_ADDRESS`, `GIANO_SPONSORSHIP_MODE`,
`GIANO_PAYMASTER_SERVICE_URL` and the `GIANO_NATIVE_CURRENCY_*` pair. For paymaster-admin these are `GIANO_CHAIN_ID`,
`GIANO_RPC_URL`, `GIANO_PAYMASTER_ADDRESS`, `GIANO_ENVIRONMENT_LABEL`, `GIANO_WALLET_RPC_URL`,
`GIANO_TIMELOCK_ADDRESS`, `GIANO_TIMELOCK_DELAYS`, `GIANO_EXPLORER_URL`, `GIANO_WRITE_GAS_LIMIT` and
`GIANO_REFRESH_SECONDS`. Rendered configuration SHALL be served with `Cache-Control: no-store`.

#### Scenario: Parity with the previous entrypoint
- **WHEN** an SPA image starts with each environment fixture that the e2e stack, the compose files and the Helm chart
  use
- **THEN** the rendered browser configuration is semantically equal (as JSON, or as the JS object for giano-example)
  to the recorded one for the same environment, and the rendered nginx configuration has the same CSP, proxy
  locations and resolver

#### Scenario: One chain
- **WHEN** wallet-web starts with a `GIANO_CHAINS` list of one chain
- **THEN** it serves a configuration with that one chain

#### Scenario: Mutually exclusive inputs
- **WHEN** wallet-web starts with `GIANO_CHAINS` and `GIANO_CHAIN_ID` set
- **THEN** it exits non-zero naming `GIANO_CHAIN_ID` and the `chainId` field of a `GIANO_CHAINS` entry, and serves
  nothing

#### Scenario: Malformed JSON input
- **WHEN** paymaster-admin or giano-example starts with a `GIANO_DEPLOYMENTS` or `GIANO_CHAINS` value that is not valid
  JSON
- **THEN** it exits non-zero with a message naming the variable

## ADDED Requirements

### Requirement: The fixture parity check runs in CI
The check that renders every recorded environment fixture through the SPA entrypoints SHALL run in CI and in the
local CI script, so a change to an entrypoint or to the Helm chart's SPA environment cannot merge unchecked.

#### Scenario: Entrypoint change
- **WHEN** a pull request changes an SPA entrypoint so that one fixture renders differently
- **THEN** a CI job fails naming that fixture
