# Spec Delta

## Purpose

Lets a local stack reproduce a first-generation Giano account, on EntryPoint v0.7 with presence-only passkey checks, and its in-place upgrade to Next Gen. Everything is built from Giano's own public sources and public dependencies, so the migration is tested against the real services.

Temporary, like `wallet-import`: it is removed with that capability (change `remove-wallet-import`).

## ADDED Requirements

### Requirement: The first-generation wallet is Giano's own wallet with two overrides
The first-generation wallet SHALL be a contract that inherits Giano's `GianoSmartWallet`. It SHALL differ only in:
- `entryPoint()`, which returns the canonical EntryPoint v0.7 address;
- passkey signature checks, which do not require the user-verification flag.

It SHALL add no storage, so an upgrade to the Next Gen implementation keeps the owner set. Its factory SHALL be Giano's own `GianoSmartWalletFactory`, constructed with the first-generation implementation.

#### Scenario: Storage-compatible upgrade
- **WHEN** a first-generation account with one passkey owner runs `executeBatch[addOwnerPublicKey(k), upgradeToAndCall(nextGenImplementation, "")]` through EntryPoint v0.7
- **THEN** the account keeps its address and both owners, and accepts operations from EntryPoint v0.9 only

#### Scenario: Presence-only passkeys
- **WHEN** a first-generation account's passkey signs without the user-verification flag
- **THEN** EntryPoint v0.7 accepts the operation, and after the upgrade EntryPoint v0.9 refuses the same key's operations with `AA24`

### Requirement: The legacy contracts are built and committed, and deployed at fixed addresses
A build step SHALL compile the following and record each one's init code and deterministic address in a committed file:
- the first-generation wallet and factory;
- the example's escrow contracts and demo token;
- EntryPoint v0.7, taken from the public `@account-abstraction/contracts` 0.7.0 release.

A dependency-free deployer SHALL deploy them through the deterministic-deployment proxy, skip any already deployed, and fail if an address differs from the committed one.

#### Scenario: EntryPoint v0.7 at its canonical address
- **WHEN** the deployer runs on a fresh Devnet A
- **THEN** EntryPoint v0.7 has code at `0x0000000071727De22E5E9d8BAf0edAc6f37da032`, and every other legacy contract has code at its committed address

#### Scenario: Deployer re-run
- **WHEN** the deployer runs again on a chain where the contracts exist
- **THEN** it deploys nothing and exits successfully

### Requirement: The e2e stack runs the legacy pieces only on request
The e2e compose stack SHALL run the legacy deployer and a digest-pinned Alto bundler for EntryPoint v0.7 on Devnet A only under a `legacy` profile. Alto SHALL start after the deployer succeeds, and its executor and utility keys SHALL be anvil accounts that no other service uses. Without the profile, the stack SHALL be unchanged.

#### Scenario: Default stack unchanged
- **WHEN** the e2e stack starts without the `legacy` profile
- **THEN** no legacy deployer or Alto container runs and Devnet A carries no legacy contracts

#### Scenario: Legacy profile
- **WHEN** the stack starts with `--profile legacy`
- **THEN** Alto answers `eth_supportedEntryPoints` with EntryPoint v0.7, and the legacy contracts are deployed on Devnet A
