# Spec Delta

## Purpose

Defines how the paymaster SDK reads the paymaster's implementation and its tenant roster, including what it does when a read fails.

## ADDED Requirements

### Requirement: One implementation read
`GianoPaymasterClient` SHALL have one `getImplementation(options)` that returns the implementation address, the source it was read from and, on request, its code. An empty implementation slot SHALL be returned as the zero address, not thrown. `readImplementationSlot`, `readImplementationWithSource` and `getImplementationCode` SHALL NOT exist.

#### Scenario: Empty slot
- **WHEN** the proxy's implementation slot is empty
- **THEN** `getImplementation` returns the zero address, and the console reports it as a health finding

### Requirement: The roster fallback applies only to a proxy without a roster
`listTenants` SHALL rebuild the roster from logs only when the paymaster does not have the on-chain roster. Any other failure of the roster read SHALL be thrown to the caller. `hasOnChainRoster` SHALL answer `false` only when the contract answers that the function does not exist, and SHALL throw on a transport failure. `getTenantIds` SHALL NOT exist.

#### Scenario: Transient RPC failure
- **WHEN** the roster read fails because the RPC is unreachable
- **THEN** `listTenants` throws, and the console states the failure instead of showing a partial list

#### Scenario: Proxy that predates the roster
- **WHEN** the paymaster's implementation has no roster functions
- **THEN** `listTenants` returns the roster rebuilt from logs
