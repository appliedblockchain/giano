## ADDED Requirements

### Requirement: The tenant page shows and edits member invites
The tenant page SHALL show whether member invites are on and how long an invite lives. The tenant editor SHALL offer a switch for `memberInvites.enabled` and a field for `memberInvites.ttlSeconds`, shown in days. Next to the switch, it SHALL say that member invites let the wallet's admin approve a new owner without a live fingerprint check, and that the tenant accepts that risk. The save SHALL go through the same `If-Match` edit as the other mutable fields.

#### Scenario: Turn invites on from the console
- **WHEN** a platform admin edits an active tenant, turns member invites on and saves
- **THEN** the tenant page shows member invites on with a 7-day lifetime, and the tenant history records the change
