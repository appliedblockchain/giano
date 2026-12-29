# Spec Delta

## Purpose

Defines what the published `@appliedblockchain/giano-*` packages export, so that only names meant for integrators are public API, and how wallet-core reports a wallet-api failure.

## ADDED Requirements

### Requirement: Packages export a curated list of names
wallet-core, paymaster-sdk and contracts SHALL export named lists from their entry points, not everything their source files export. A name tagged internal SHALL NOT be exported or appear in the type declarations.

#### Scenario: Internal helper
- **WHEN** an integrator imports `parseDerSignature` from wallet-core
- **THEN** the import fails to typecheck

#### Scenario: Workspace consumers
- **WHEN** every workspace package, service and the e2e project is typechecked against the curated lists
- **THEN** all of them pass

### Requirement: The export list is pinned
Each published package SHALL have a test that fails when its set of exported names changes, so a new public name is a reviewed decision.

#### Scenario: Accidental export
- **WHEN** a source file's new helper becomes reachable from a package entry point
- **THEN** that package's export test fails

### Requirement: Contracts offers subpath entry points
The contracts package SHALL offer `./abis`, `./addresses`, `./chains` and `./timelock` beside its root entry point, so a consumer of an address does not load the ABIs.

#### Scenario: Address only
- **WHEN** a consumer imports `gianoAddresses` from the `./addresses` subpath
- **THEN** the ABI module is not loaded

### Requirement: Deprecated aliases are gone
The packages SHALL NOT export `setConnectChoice`, `ChainType.HARDHAT`, the management controller's `signInWithExistingPasskey`, `backendChainDescriptorSchema` or `SendTransactionFnParams`, and `passkeyName` SHALL take two parameters. The connector SHALL NOT read the `giano:sdk:session` storage key.

#### Scenario: Session under the legacy key
- **WHEN** a user whose session is stored only under `giano:sdk:session` opens a dApp on the new connector
- **THEN** the dApp shows them as not connected, and connecting again works

### Requirement: wallet-api failures are one error type
wallet-core SHALL report every failed wallet-api call as a `WalletApiError` with a `code` and, when there was a response, its `status`. A missing session and a replaced session SHALL carry the codes `no-session` and `session-replaced`. `WalletManagementApiError` and `SponsorshipRefusedError` SHALL be subclasses of it, and a refused current session SHALL still be a `SessionEndedError`.

#### Scenario: Session replaced during a sign-in call
- **WHEN** the session is replaced while the injection calls wallet-api
- **THEN** the caller receives a `WalletApiError` with code `session-replaced`

### Requirement: Links the wallet hands out use the configured wallet origin
When a wallet origin is configured with `walletOrigin`, every link the kit builds SHALL use it: invite links and pairing links.

#### Scenario: Pairing link
- **WHEN** a management controller configured with `walletOrigin` `https://wallet.example` starts adding a passkey on another device
- **THEN** the pairing URL starts with `https://wallet.example`
