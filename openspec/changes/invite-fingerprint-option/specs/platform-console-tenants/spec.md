## MODIFIED Requirements

### Requirement: The tenant page shows and edits member invites
The tenant page SHALL show whether member invites are on and how long an invite lives. The tenant editor SHALL offer a switch for `memberInvites.enabled` and a field for `memberInvites.ttlSeconds`, shown in days. Next to the switch, it SHALL say that member invites let the wallet's admin approve a new owner without a live fingerprint check, and that the tenant accepts that risk. With invites on, the editor SHALL offer a switch for `memberInvites.fingerprintCheck`, and say next to it that without the check nothing shows the admin that someone else used the link, and that approving that passkey gives it full control. The editor SHALL NOT offer that switch when wallet-api does not have the option. A save SHALL send only the `memberInvites` fields the platform admin changed, and turning invites on SHALL also send a ticked fingerprint check. The tenant page SHALL say when the check is off. The save SHALL go through the same `If-Match` edit as the other mutable fields.

#### Scenario: Turn invites on from the console
- **WHEN** a platform admin edits an active tenant, turns member invites on and saves
- **THEN** the tenant page shows member invites on with a 7-day lifetime, and the tenant history records the change

#### Scenario: Turn the fingerprint check off from the console
- **WHEN** a platform admin edits a tenant with member invites on, turns the fingerprint check off and saves
- **THEN** the tenant page says that members are approved with no fingerprint check, and the tenant history records the change

#### Scenario: Another admin turned invites off meanwhile
- **WHEN** a platform admin changes only the fingerprint check, the save meets a 412 because another admin turned invites off, and the platform admin saves again
- **THEN** member invites stay off
