## MODIFIED Requirements

### Requirement: Updates are optimistic and versioned
`PATCH /v1/platform/tenants/:slug` SHALL accept only these fields: `rpName`, `expectedOrigins`, `allowedDappOrigins`, `corsOrigins`, `openRegistration`, `policy`, `branding` and `memberInvites`. It SHALL require `If-Match: "<version>"`. Every tenant write SHALL increment `version`, seed writes included. The response codes are:
- no `If-Match`: `428 precondition-required`;
- a stale version: `412 version-mismatch`, with the current version in the body;
- success: `200` with the updated tenant.

#### Scenario: Concurrent edits
- **WHEN** two platform admins patch the same tenant with the same `If-Match` version
- **THEN** one receives 200, and the other receives 412 with the new version

#### Scenario: Missing precondition
- **WHEN** a patch arrives without `If-Match`
- **THEN** the response is 428

#### Scenario: Turn member invites on
- **WHEN** a platform admin patches a tenant with `memberInvites: { enabled: true }`
- **THEN** the response is 200, the tenant's `memberInvites` is `{ enabled: true, ttlSeconds: 604800, fingerprintCheck: true }`, and the change is in the tenant history

#### Scenario: Turn the fingerprint check off
- **WHEN** a platform admin patches a tenant with `memberInvites: { fingerprintCheck: false }`
- **THEN** the rest of `memberInvites` is kept, the change is in the tenant history, and a later patch that does not name the
  option leaves it off
