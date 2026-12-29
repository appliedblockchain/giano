# Spec Delta

## MODIFIED Requirements

### Requirement: Settings writes are versioned
The settings (`enabled`, `maxCostPerTxWei`, `walletManagement` and `lowBalanceThresholdWei`) SHALL carry a `version`, which every settings write increments. A rules-API change SHALL NOT change the settings version. Every settings write SHALL check `If-Match` and write under one per-tenant lock, so a write that gets `200` never overwrites a concurrent one. A tenant with no settings has version `0`. `GET /v1/admin/sponsorship` SHALL return the `version` in the body and as `ETag: "<version>"`. A `PUT` or `PATCH` with `If-Match: "<version>"` that does not match the stored version SHALL be refused with `412 version-mismatch`, with the current version in the body. A write without `If-Match` SHALL be refused with `428`. Enabling sponsorship SHALL require `maxCostPerTxWei`, and SHALL NOT require any rule.

#### Scenario: Two edits from the same version
- **WHEN** two writes carry the same `If-Match` version
- **THEN** one succeeds, and the other receives `412` with the new version

#### Scenario: Enable before adding rules
- **WHEN** a tenant with no rules enables sponsorship with a cap
- **THEN** the write succeeds, and operations are refused with `no-sponsorship-config` until a rule is active

#### Scenario: Write without If-Match
- **WHEN** a tenant backend sends `PUT /v1/admin/sponsorship` without `If-Match`
- **THEN** the response is `428`, and nothing is written

#### Scenario: First write for a tenant with no settings
- **WHEN** a provisioning script sends `PUT` with `If-Match: "0"` for a tenant that has no settings
- **THEN** the write succeeds

## ADDED Requirements

### Requirement: The settings have no allowlist field
The sponsorship settings SHALL NOT have an `allowlist` field: `GET /v1/admin/sponsorship` SHALL NOT return it, and a `PUT` or `PATCH` whose body has it SHALL be refused with `400`, saying to use the rules routes. A settings write SHALL NOT change any rule. An `allowlist` value that an earlier release stored SHALL be ignored when the settings are read, SHALL NOT make the settings invalid, and SHALL NOT be written again.

#### Scenario: A script that still sends the allowlist
- **WHEN** a script sends `PUT /v1/admin/sponsorship` with an `allowlist`
- **THEN** the response is `400` naming `allowlist` and the rules routes, and nothing is written

#### Scenario: Settings stored by an earlier release
- **WHEN** wallet-api reads settings whose stored value still holds an `allowlist`
- **THEN** the settings are valid, the tenant's operations are sponsored by its rules as before, and the response has no `allowlist`

#### Scenario: Rules survive the upgrade
- **WHEN** wallet-api of this release starts on a database whose rules were created from an allowlist by an earlier release
- **THEN** every such rule is still active, and no rule is created, changed or removed at start-up

#### Scenario: Provisioning through the rules routes
- **WHEN** `contracts:sponsorship` provisions a tenant's sponsorship
- **THEN** it writes the settings with `If-Match` and creates one rule per contract through the rules routes

## REMOVED Requirements

### Requirement: The allowlist field keeps working for one minor release
**Reason**: The compatibility window it promised has passed. The field cannot express a rule's `clientReference` or `expiresAt`, and keeping it in step with the rules cost a mirror in the stored settings and a reconcile at every boot and every hour.
**Migration**: Read and write contracts through `GET`, `POST`, `PATCH` and `DELETE /v1/admin/sponsorship/rules`. Every allowlist entry already is a rule (migration 0017), so no data moves. Send `If-Match` on every settings write. Do not roll back to a release that still mirrors the allowlist after rules have been changed on this release: its reconcile would set the rules back to the stored allowlist.
