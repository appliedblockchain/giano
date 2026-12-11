# Spec Delta

## Purpose

Defines what remains of wallet imports after the import routes are removed: wallets bound to an imported address keep working on the chain where they are deployed, and the audit record of each import is kept.

## ADDED Requirements

### Requirement: An imported credential keeps signing in and transacting
A credential bound to an imported address SHALL keep working after the import routes are removed. Its user SHALL sign in on the wallet origin through the ordinary authentication ceremony, the session SHALL be scoped to the imported address, and the relay, the paymaster and sponsorship SHALL apply to that address as they do to a derived wallet.

#### Scenario: Sign in after the removal
- **GIVEN** a user whose credential was bound to an imported address before imports were removed
- **WHEN** the user signs in with that passkey and sends a token transfer on the import chain
- **THEN** the session's wallet is the imported address, the operation's sender is that address, and the tenant sponsors it under its normal rules

### Requirement: An imported wallet acts only where it is deployed
An imported wallet SHALL be offered for signing only on chains where its account is deployed. On any other served chain the wallet SHALL report the chain as unavailable for this wallet, and SHALL NOT build a factory deployment, because that deployment would create a different, empty account.

#### Scenario: Another served chain
- **WHEN** a user of a wallet imported on chain A selects chain B, where the address has no code
- **THEN** the wallet reports that this wallet is not available on chain B, and no user operation with a factory deployment is built

### Requirement: The audit record of each import is kept
Removing imports SHALL NOT delete or rewrite any wallet-management log entry written by an import. Each `import-completed` entry SHALL remain readable with the imported address, the user, the external user id, the chain, the credential id, and the key's x, y and fingerprint.

#### Scenario: Audit after the removal
- **GIVEN** an import completed before imports were removed
- **WHEN** the removal's migration has run
- **THEN** the import's `import-completed` and `owner-added` entries are still in the wallet-management log, unchanged
