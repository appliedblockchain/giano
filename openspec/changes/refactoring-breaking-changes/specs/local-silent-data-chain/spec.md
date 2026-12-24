# Spec Delta

## MODIFIED Requirements

### Requirement: The BYO wallet fixture serves a list of chains
wallet-byo SHALL accept a list of chains, each with an id and a name, and SHALL serve every chain in the list. In a devnet checkout with no chain variables, it SHALL serve every devnet chain. It SHALL NOT accept the pair `CHAIN_ID` / `CHAIN_B_ID`, and SHALL refuse to start when one of the pair or of their name variables is set.

#### Scenario: Three chains
- **WHEN** the fixture starts with a list of 31337, 31338 and 31339
- **THEN** a dApp can connect to each of the three chains through it

#### Scenario: Legacy pair
- **WHEN** only `CHAIN_ID` and `CHAIN_B_ID` are set
- **THEN** the fixture exits non-zero with a message that names `CHAIN_ID` and `CHAINS`, before it serves anything

#### Scenario: Both forms set
- **WHEN** both the list and `CHAIN_ID` are set
- **THEN** the fixture exits non-zero with a message that names `CHAIN_ID` and `CHAINS`, before it serves anything
