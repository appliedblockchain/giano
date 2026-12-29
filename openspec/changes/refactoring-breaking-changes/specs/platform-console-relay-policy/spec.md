# Spec Delta

## MODIFIED Requirements

### Requirement: Platform admins can edit a chain's stored relay policy
`PUT /v1/platform/chain-policies/:chainId` SHALL replace the stored policy of a served chain. It SHALL require `If-Match` with the current version, SHALL refuse an empty allowlist, a malformed address, a cap that is not a positive integer and an unknown field with 400 naming each one, and SHALL refuse a chain wallet-api does not serve with 404. `GET /v1/platform/chain-policies/:chainId/history` SHALL list the chain's changes, newest first, paged as the `list-pagination` capability defines, and SHALL refuse a malformed `cursor` with 400.

#### Scenario: A valid edit
- **WHEN** a platform admin sends a valid policy with the current version
- **THEN** the policy is stored, the response carries the new version and effective policy, and the next operation on that chain uses it

#### Scenario: An empty allowlist
- **WHEN** a platform admin sends `allowedTargets: []`
- **THEN** the write is refused with 400, saying to send `"any"` or addresses

#### Scenario: A cursor from another chain
- **WHEN** a platform admin reads chain 8453's history with a `nextCursor` returned for chain 1
- **THEN** the response contains only entries of chain 8453 that are older than the cursor's position
