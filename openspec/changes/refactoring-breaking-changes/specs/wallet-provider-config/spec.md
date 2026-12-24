# Spec Delta

## Purpose

Defines how a wallet origin configures the chains of the wallet-core provider and which hooks it injects, so a misconfiguration fails when the provider is created.

## ADDED Requirements

### Requirement: Chains are configured as one list
`createGianoProvider` SHALL take `chains`, a list of `{ chain, transport, bundler, factoryAddress }`, and SHALL NOT take the separate `transports`, `bundlers` and `factoryAddresses` maps.

#### Scenario: Two chains
- **WHEN** a wallet origin creates a provider with two chain entries
- **THEN** switching between the two chains uses each entry's transport, bundler and factory

### Requirement: The configuration is checked at construction
`createGianoProvider` SHALL fail when the list is empty, when two entries have the same chain id, when an entry lacks a field, or when the initial chain is not in the list. The error SHALL name the chain id and the field.

#### Scenario: Entry without a bundler
- **WHEN** a provider is created with an entry for chain 8453 that has no bundler
- **THEN** creation fails, naming chain 8453 and `bundler`

### Requirement: createGianoProvider returns the provider
`createGianoProvider` SHALL return the provider. It SHALL NOT return a client captured for the initial chain.

#### Scenario: After a chain switch
- **WHEN** a wallet origin switches chain
- **THEN** it holds no object from provider creation that still points at the previous chain

### Requirement: The injection has only the hooks the provider needs
`GianoProviderInjection` SHALL NOT have `onCredentialKey`, `decodeUserId`, `getNameForWallet`, `submitUserOperation` or `setConnectChoice`, and `onCredentialCreated` SHALL NOT return an address. The provider SHALL submit user operations through its bundler client.

#### Scenario: Sign-out everywhere
- **WHEN** a wallet origin uses the wallet-api injection
- **THEN** it still offers sign-out and sign-out everywhere

#### Scenario: Passkey name
- **WHEN** a connect creates a passkey
- **THEN** its name still comes from the wallet's own injection, never from the application's params
