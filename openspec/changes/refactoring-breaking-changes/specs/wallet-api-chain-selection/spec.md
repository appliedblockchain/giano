# Spec Delta

## Purpose

Defines how wallet-api is told which chains it serves, how a request names the chain it is for, and the single route through which a wallet submits user operations.

## ADDED Requirements

### Requirement: The chain document is the only chain configuration
wallet-api SHALL read the chains it serves from `GIANO_CHAINS` alone. A deployment with one chain SHALL configure a list of one entry.

#### Scenario: One chain
- **WHEN** wallet-api starts with a `GIANO_CHAINS` list of one entry
- **THEN** it serves that chain

#### Scenario: No chain document
- **WHEN** wallet-api starts without `GIANO_CHAINS`
- **THEN** it exits non-zero with a message that names `GIANO_CHAINS`

### Requirement: A leftover scalar chain variable stops start-up
wallet-api SHALL refuse to start when one of the removed single-chain variables is set: `CHAIN_ID`, `RPC_URL`, `BUNDLER_URL`, `ENTRYPOINT_ADDRESS`, `FACTORY_ADDRESS`, `IMPLEMENTATION_ADDRESS`, `USEROP_ALLOWED_TARGETS` or `USEROP_ALLOWED_PAYMASTERS`. The message SHALL name the variable and the `GIANO_CHAINS` field that replaces it.

#### Scenario: Upgraded deployment still on the shorthand
- **WHEN** wallet-api starts with `GIANO_CHAINS` set and `RPC_URL` still set
- **THEN** it exits non-zero, naming `RPC_URL` and the `rpcUrl` field of a `GIANO_CHAINS` entry

#### Scenario: Variables of other programs
- **WHEN** the `provision-sponsorship` task runs with its own `CHAIN_ID` list
- **THEN** it runs as before, because that variable belongs to the task and not to wallet-api's configuration

### Requirement: Every chain-scoped request names its chain
A route that acts on one chain SHALL require the chain id in the place that route defines (the path, the query string or the body), whatever the number of chains served. A request that does not name it SHALL be refused with `400 chain-required`. A chain wallet-api does not serve SHALL be refused with `400 unsupported-chain`.

#### Scenario: One chain served, chain omitted
- **WHEN** a tenant backend calls `GET /v1/admin/sponsorship` without `chainId` on a wallet-api that serves one chain
- **THEN** the response is `400 chain-required`

#### Scenario: Chain named
- **WHEN** the same call carries `?chainId=` of a served chain
- **THEN** it is answered for that chain

### Requirement: The relays have no chainless route
The bundler relay and the RPC relay SHALL exist only as `POST /v1/bundler/:chainId` and `POST /v1/rpc/:chainId`.

#### Scenario: Chainless relay call
- **WHEN** a client posts to `/v1/bundler` or `/v1/rpc`
- **THEN** the response is 404

### Requirement: User operations are submitted through the bundler relay only
A wallet SHALL submit a user operation with `eth_sendUserOperation` on `POST /v1/bundler/:chainId`. `POST /v1/userops` SHALL NOT exist. `GET /v1/userops/:hash` and `GET /v1/userops/:hash/receipt` SHALL stay. The relay SHALL apply the same session check, relay policy, duplicate handling and rate limit that `POST /v1/userops` applied.

#### Scenario: Removed route
- **WHEN** a client posts to `/v1/userops`
- **THEN** the response is 404

#### Scenario: Receipt polling
- **WHEN** a dApp polls `GET /v1/userops/:hash/receipt` for an operation submitted through the relay
- **THEN** it receives the receipt as before

### Requirement: A relay refusal reaches the wallet UI with the same failure code
The wallet SDK SHALL report a refused submission with the failure code it reported for the removed route: a policy refusal as a policy refusal, a rate limit as `rate-limited`, an unavailable bundler as `unavailable`, and a refused session as an ended session.

#### Scenario: Rate limited
- **WHEN** the relay answers a submission with the JSON-RPC error for a rate limit
- **THEN** the wallet UI is told `rate-limited`, not `network`

#### Scenario: Policy refusal
- **WHEN** the relay refuses an operation under the relay policy
- **THEN** the wallet UI receives the refusal with the rule that refused it
