# Spec Delta

## Purpose

Defines one paging contract for wallet-api's list and history endpoints, so a client pages every one of them the same way and can always reach the next page.

## ADDED Requirements

### Requirement: List and history endpoints page by cursor
Every wallet-api endpoint that returns a list which can grow without bound SHALL accept `limit` and `cursor` query parameters and SHALL return `nextCursor`: an opaque string when more entries exist, `null` when none do. Entries SHALL be ordered newest first, with a tiebreaker so that no entry is skipped or repeated across pages.

#### Scenario: Reaching the second page
- **WHEN** a client reads sponsorship decisions with `limit=100` and more than 100 exist
- **THEN** the response carries a `nextCursor`, and a request with that cursor returns the next 100

#### Scenario: Last page
- **WHEN** no older entry exists
- **THEN** `nextCursor` is `null`

#### Scenario: Entries with the same timestamp
- **WHEN** two settlements have the same observation time and fall on a page boundary
- **THEN** each appears exactly once across the two pages

### Requirement: The paged endpoints are named
The cursor contract SHALL apply to the sponsorship rules, rule events, settings history, spend and decisions; to the transaction-mapping history; and to the platform histories of tenants, chain policies, the sponsorship signer and platform admins. Lists that are bounded by configuration (tenants, platform admins, chains, a user's credentials, pending additions) SHALL stay unpaged.

#### Scenario: Platform admin history
- **WHEN** more than one page of platform admin history exists
- **THEN** `GET /v1/platform/admins/history` returns a `nextCursor`, where it returned only the newest 100 before

#### Scenario: A bounded list
- **WHEN** a platform admin lists the tenants
- **THEN** the response has every tenant and no `nextCursor`

### Requirement: A cursor that cannot be used is refused
A `cursor` that is malformed SHALL be refused with `400 validation`. A `limit` outside the endpoint's range SHALL be refused with `400 validation`. The former `before` query parameter SHALL NOT be accepted.

#### Scenario: Malformed cursor
- **WHEN** a client sends `cursor=not-a-cursor`
- **THEN** the response is `400 validation`

#### Scenario: Former parameter
- **WHEN** a client sends `before=<id>` to a history endpoint
- **THEN** the response is `400 validation`, naming the unknown parameter

### Requirement: The console pages with the cursor
The paymaster console SHALL load older history through `nextCursor` on every history view it has.

#### Scenario: Look further back
- **WHEN** a platform admin asks for older entries of a tenant's history
- **THEN** the console requests the page after the `nextCursor` it holds and appends it
