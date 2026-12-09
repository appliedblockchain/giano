# Spec Delta

## Purpose

Lets a tenant bring an existing, already-deployed account under Giano's management with a new wallet-origin passkey, such as a first-generation Giano account (EntryPoint v0.7) upgraded in place to Next Gen. The account keeps its address, funds and contracts, and wallet-api never binds it until the chain shows the account is a Next Gen Giano wallet owned by the new key.

This capability is temporary. It serves one client's migration and is removed, when admins and engineers judge that migration done, by deploying a version of the Giano services without it (change `remove-wallet-import`). It has no enable or disable setting and no end date.

## ADDED Requirements

### Requirement: Only the tenant's backend opens an import
wallet-api SHALL open an import slot only on a request authenticated with a tenant admin API key, and the slot SHALL belong to that key's tenant. The request names an external user id, an account address, one served chain id and a return origin. A request without a valid admin key SHALL be refused `401`, whatever the tenant's `open_registration` setting.

#### Scenario: Tenant admin opens an import
- **WHEN** a tenant's backend posts an import for user `u-1`, address `A` and chain `31337` with its own admin key
- **THEN** wallet-api answers with a slot id, a single-use claim code and an expiry

#### Scenario: No admin key
- **WHEN** an import is opened with no admin key, or with a key no tenant holds
- **THEN** the response is `401` and no slot exists

#### Scenario: Slots belong to the key's tenant
- **WHEN** tenant A's backend opens a slot, and tenant B's admin key reads or completes it
- **THEN** both answer `404`, as for a slot that does not exist

### Requirement: An import is refused for an account that is not importable
When opening a slot, wallet-api SHALL refuse with `409` in each of these cases:
- the account has no code on the named chain;
- the account's code is not the Giano ERC-1967 proxy;
- a credential that has not been removed in that tenant is already bound to the address;
- the user already holds an active credential.

It SHALL refuse with `422` if the chain is not one wallet-api serves, or if the return origin is not one of the tenant's allowed dApp origins.

#### Scenario: Not deployed
- **WHEN** an import names an address with no code on the named chain
- **THEN** the response is `409` `import-not-deployed`

#### Scenario: Foreign contract
- **WHEN** an import names a contract whose runtime code is not the Giano ERC-1967 proxy
- **THEN** the response is `409` `import-not-giano-proxy`

#### Scenario: Already managed
- **WHEN** an import names an address that a credential in the tenant is already bound to and that credential has not been removed
- **THEN** the response is `409` `import-already-bound`

#### Scenario: Return origin not allowed
- **WHEN** an import names a return origin that is not in the tenant's allowed dApp origins
- **THEN** the response is `422` and no slot exists

### Requirement: A slot is claimed with its code on the tenant's wallet origin
On the tenant's wallet origin, wallet-api SHALL exchange an open slot's claim code for a registration challenge of a kind used only for imports. The response SHALL carry the RP ID, the account address, the chain id and the user handle, and SHALL NOT include a session. The ordinary registration endpoint SHALL never accept that challenge. Claim attempts SHALL be rate limited like other ceremonies.

#### Scenario: Claim
- **WHEN** the wallet origin posts a valid open claim code
- **THEN** it receives a challenge, the RP ID, the account address and the chain id, and no session token

#### Scenario: Import challenge on ordinary registration
- **WHEN** an import challenge is submitted to `/v1/webauthn/registration/verify`
- **THEN** it is refused as an unknown challenge and no credential or session is created

#### Scenario: Code from another tenant
- **WHEN** a claim code is presented on a different tenant's wallet origin
- **THEN** the response is `404`, the same response an unknown code gets

### Requirement: The new passkey is deposited inert, with user verification
Filling a slot SHALL verify the registration response against the tenant's RP ID and expected origins, and SHALL require the user-verification flag. A fill SHALL consume the challenge and store the public key in the slot. A fill SHALL NOT create a credential, a session or an on-chain owner. A slot SHALL accept one fill only.

#### Scenario: Passkey without user verification
- **WHEN** a slot is filled with a registration response whose UV flag is not set
- **THEN** the response is `400` `verification-failed` and the slot stays open

#### Scenario: Successful fill
- **WHEN** a slot is filled with a valid response with UV
- **THEN** the slot is `filled` and holds the key's x and y, and no credential row or session exists for it

#### Scenario: Second fill
- **WHEN** a filled slot is filled again
- **THEN** the response is `409` and the stored key is unchanged

### Requirement: The tenant's backend can read a slot
On the tenant's admin key, wallet-api SHALL return a slot's status, account address, chain id and expiry. Once the slot is filled, it SHALL also return the deposited key's x and y and the key's fingerprint, computed as for pending additions. Slots of other tenants SHALL answer `404`.

#### Scenario: Read a filled slot
- **WHEN** the tenant's backend reads a filled slot
- **THEN** it receives status `filled`, the key's x and y, and a fingerprint equal to the one the wallet origin displayed

### Requirement: Completion binds the credential only after the chain confirms
On the tenant's admin key, completing a filled slot SHALL bind it only if, on the slot's chain:
- the account's code is the Giano ERC-1967 proxy;
- its implementation slot equals the factory's `implementation()`;
- its `entryPoint()` is the chain's EntryPoint;
- `isOwnerPublicKey(x, y)` is true for the deposited key.

Binding creates the user if needed and a credential for the slot's address, consumes the slot and writes an audit entry, in one transaction. It SHALL NOT issue a session.

#### Scenario: Complete after the upgrade
- **WHEN** the account was upgraded to the Next Gen implementation and the deposited key was added as an owner, and the backend completes the slot
- **THEN** a credential exists for the user with wallet address equal to the imported address, the slot is `consumed`, and an audit entry records the import

#### Scenario: Complete before the upgrade
- **WHEN** the backend completes a filled slot while the account still runs the legacy implementation
- **THEN** the response is `409` `import-not-upgraded` and the slot stays `filled`

#### Scenario: Key not an owner
- **WHEN** the account runs the Next Gen implementation but the deposited key is not an owner
- **THEN** the response is `409` `import-key-not-owner` and the slot stays `filled`

#### Scenario: Chain cannot be read
- **WHEN** the slot's chain does not answer during completion
- **THEN** the response is `503`, nothing is bound, and the slot stays `filled`

#### Scenario: Completion retried
- **WHEN** the backend completes a slot that is already `consumed`
- **THEN** the response is the same success with the same credential, and no second credential row is created

#### Scenario: Address bound in the meantime
- **WHEN** another credential in the tenant was bound to the same address after the slot was opened, and the slot is completed
- **THEN** the response is `409` `import-already-bound` and nothing is bound

### Requirement: Slots expire
An open slot SHALL expire after a configurable time, by default 10 minutes and at most 30. A filled slot SHALL read as completable for a configurable time, by default 24 hours, and as expired after it. An expired slot SHALL refuse claim and fill with `410`, and SHALL refuse completion with `410` only if it was never filled. Expiry SHALL keep a slot's deposited key.

#### Scenario: Open slot expires
- **WHEN** a slot is not filled within its open lifetime and is then claimed
- **THEN** the response is `410` `import-expired`

#### Scenario: Expired before the fill
- **WHEN** a slot that expired while still open is completed
- **THEN** the response is `410` `import-expired`

#### Scenario: Filled slot past its window
- **WHEN** a filled slot's completion window has passed and its claim code is presented again
- **THEN** the response is `410` `import-expired`, and the slot still holds its key

#### Scenario: Completed late
- **WHEN** a slot filled 2 hours ago is completed after the upgrade lands
- **THEN** the import completes

### Requirement: A filled slot stays completable after its window
Completion of a filled slot whose completion window has passed SHALL run the same chain checks and bind on the same terms as within the window. The chain check, not the window, authorises the binding: by then the account's owner may already have signed the irreversible upgrade, and the deposited key is the user's only way back into Giano.

#### Scenario: Completed after the window
- **WHEN** a filled slot's completion window has passed, so it reads as `expired`, and the backend completes it after the upgrade and the owner addition landed
- **THEN** the import completes as within the window, and its `import-completed` entry records that it completed after the window

#### Scenario: Completed after the window, before the upgrade
- **WHEN** a filled slot's completion window has passed and the account still runs the legacy implementation
- **THEN** the response is `409` `import-not-upgraded` and nothing is bound

### Requirement: The imported credential records where its passkey is stored
A fill SHALL record the passkey's AAGUID, device type and backup flag, and the device and browser it was created on, and completion SHALL copy them to the credential, as for a passkey added from another device (PS-1).

#### Scenario: Where the passkey is stored
- **WHEN** a slot is filled from an iPhone in Safari with a synced passkey whose AAGUID names its provider, and the import later completes
- **THEN** the credential carries that AAGUID, device type `multiDevice`, backed up, and "added from" iPhone and Safari

### Requirement: Registration waits for an import in progress
While a user has an import slot that is open and not past its expiry, or filled and inside its completion window, wallet-api SHALL refuse to register a passkey for that user with `409` `import-in-progress`, both when registration options are requested and when a registration is verified. Otherwise a connect during the move would give the user a new, derived wallet, and completion would then be refused with `import-user-has-credential` after the account's owner signed the upgrade.

#### Scenario: Connect before the import completes
- **WHEN** the user's passkey was deposited into an import, and before completion the wallet origin requests registration options for that user
- **THEN** the response is `409` `import-in-progress`, and no challenge is issued

#### Scenario: Options requested before the import was opened
- **WHEN** registration options were issued for a user, an import is then opened and filled for that user, and the registration is verified
- **THEN** the response is `409` `import-in-progress`, no credential is created, and the import still completes

#### Scenario: Import expired unfilled
- **WHEN** a user's only import slot expired before it was filled
- **THEN** registration for that user proceeds as usual

### Requirement: An imported credential signs in and transacts like any other
After completion, the user SHALL sign in on the wallet origin with the imported passkey through the ordinary authentication ceremony. The session SHALL be scoped to the imported address. The relay, the paymaster and sponsorship SHALL apply to that address exactly as they do to a derived wallet.

#### Scenario: Sponsored operation from an imported wallet
- **WHEN** the user signs in with the imported passkey and sends a token transfer on the import chain
- **THEN** the session's wallet is the imported address, the operation's sender is that address, and the tenant sponsors it under its normal rules

### Requirement: An imported wallet acts only where it is deployed
An imported wallet SHALL be offered for signing only on chains where its account is deployed. On any other served chain the wallet SHALL report the chain as unavailable for this wallet. It SHALL NOT build a factory deployment, because that deployment would create a different, empty account.

#### Scenario: Another served chain
- **WHEN** a user of a wallet imported on chain A selects chain B, where the address has no code
- **THEN** the wallet reports that this wallet is not available on chain B, and no user operation with a factory deployment is built

### Requirement: The wallet origin shows the key and returns it only to an allowed origin
After a successful fill, the wallet origin SHALL show the new key's fingerprint. If it was opened by another window, it SHALL post the key's x, y and fingerprint to its opener addressed to the slot's return origin, so that the browser delivers it only to a page on that origin.

#### Scenario: Opener on the return origin
- **WHEN** the import view was opened by `http://escrow.localhost`, the slot's return origin, and the fill succeeds
- **THEN** the opener receives one message with x, y and the fingerprint

#### Scenario: Opener on another origin
- **WHEN** the import view was opened by an origin other than the slot's return origin
- **THEN** no message is posted, and the view still shows the fingerprint

### Requirement: Every import transition is audited
wallet-api SHALL write an audit entry in the wallet management log for each import slot that is opened, filled, completed, refused at completion or expired. Each entry SHALL carry the tenant, the user's external id, the address, the chain and the outcome.

#### Scenario: Refused completion is audited
- **WHEN** a completion is refused with `import-not-upgraded`
- **THEN** the wallet management log has an entry for that slot with outcome `refused` and reason `import-not-upgraded`

### Requirement: The completion entry is a complete record of the import
The `import-completed` entry SHALL be written in the same transaction as the binding. Besides the fields of every import entry, it SHALL carry the bound credential's id and the imported key's x, y and fingerprint, so that it remains a complete record of the import after the import slots are deleted.

#### Scenario: The completion entry stands on its own
- **WHEN** an import completes
- **THEN** its `import-completed` entry names the imported address, the user, the external user id, the chain, the credential id, and the key's x, y and fingerprint, and the fingerprint equals the one the wallet origin showed

### Requirement: The import client is not part of a published SDK
The wallet origin's import client SHALL live in the wallet origin application. The published SDK packages (`giano-wallet-core`, `giano-wallet-kit`, `giano-connector`) SHALL NOT export any import API, so that removing imports changes no published package.

#### Scenario: Removing imports
- **WHEN** the import page and its client are deleted from the wallet origin
- **THEN** no published SDK package changes, and integrators need no new release
