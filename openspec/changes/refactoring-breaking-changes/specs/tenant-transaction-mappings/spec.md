# Spec Delta

## MODIFIED Requirements

### Requirement: Admin can create or replace a mapping
`PUT /v1/admin/tx-mappings/:contract?chainId=…` with an ERC-7730 descriptor as the body SHALL validate the descriptor and, when valid, store it, replacing any existing mapping for that key. The chain SHALL be selected as for other admin routes: `chainId` is required whatever the number of chains served, and a request without it is refused with `400 chain-required`. Validation SHALL reject, with one issue per violation each carrying a JSON path and message and no partial write: a descriptor that fails ERC-7730 validation; a descriptor whose deployments do not include the requested `(chainId, contract)`; a body larger than 64 KiB; a `:contract` that is not a 20-byte hex address.

#### Scenario: Valid write
- **WHEN** an admin PUTs a valid descriptor bound to the requested chain and contract
- **THEN** the response is 200 with the stored descriptor and an `updatedAt` timestamp, and a subsequent read returns it

#### Scenario: Descriptor not bound to the requested contract
- **WHEN** the descriptor's deployments list a different address, or the same address on another chain only
- **THEN** the response is 400 with an issue at the deployments path explaining the mismatch, and nothing is stored

#### Scenario: Invalid descriptor
- **WHEN** the descriptor references a parameter path that does not exist in the function ABI
- **THEN** the response is 400 with the issue path and message, and nothing is stored

#### Scenario: Replace
- **WHEN** an admin PUTs a second descriptor for a key that already has one
- **THEN** the new descriptor replaces the old one atomically, and the old one is retained in history

#### Scenario: Chain omitted on a single-chain deployment
- **WHEN** an admin PUTs a descriptor without `chainId` on a wallet-api that serves one chain
- **THEN** the response is `400 chain-required`, and nothing is stored
