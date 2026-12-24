# Spec Delta

## Purpose

Defines the value of the `tenant` label on wallet-api's Prometheus metrics, so series of different metrics can be joined by tenant.

## ADDED Requirements

### Requirement: The tenant label is the tenant slug
Every wallet-api metric with a `tenant` label SHALL carry the tenant's slug as its value, including `giano_sponsorship_decisions_total`, `giano_sponsorship_signatures_total` and `giano_wallet_management_events_total`. No metric SHALL carry the tenant's UUID.

#### Scenario: Joining sponsorship and relay series
- **WHEN** tenant `acme` has a sponsored operation relayed
- **THEN** the sponsorship decision counter and the relay counter both have a series with `tenant="acme"`

#### Scenario: Tenant that cannot be resolved
- **WHEN** a decision is recorded for a request whose tenant is not known
- **THEN** the label value is `unknown`
