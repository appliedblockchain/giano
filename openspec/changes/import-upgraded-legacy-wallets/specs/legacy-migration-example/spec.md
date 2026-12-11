# Spec Delta

## Purpose

A reference client app, "Escrow Market", that embeds a first-generation Giano wallet and migrates its users to Next Gen Giano. It shows the whole path a client takes, and it uses Next Gen only through the public Giano surface, as every other integration does.

Temporary, like `wallet-import`: it is removed with that capability (change `remove-wallet-import`).

## ADDED Requirements

### Requirement: The app embeds a first-generation wallet on its own origin
The app SHALL be served at `http://escrow.localhost`. It SHALL let a user:
- create an account with a passkey for that origin's RP ID, through the first-generation factory;
- receive demo dollars;
- send them;
- fund an escrow the app's backend opened for them.

Every operation SHALL be signed in the page by the user's passkey and sent through EntryPoint v0.7 to the v0.7 bundler, by way of the app's backend.

#### Scenario: First-generation account works
- **WHEN** a user creates an account and sends 10 demo dollars
- **THEN** the transfer lands through EntryPoint v0.7, and the account runs the first-generation implementation

#### Scenario: Escrow funded from the embedded wallet
- **WHEN** the backend opens an escrow with the user as payer, and the user approves and funds it in one batch
- **THEN** the escrow holds the amount and its state is funded

### Requirement: The migration uses the documented import and the stock wallet
To move a user to Next Gen, the app SHALL:
1. open an import through Giano's tenant admin API, from its backend;
2. open the stock wallet's import page with the claim code;
3. receive the new key from the import page;
4. check with Giano that the key is the one it deposited, and show the key's fingerprint;
5. have the user sign the B2 batch with the first-generation passkey, through EntryPoint v0.7;
6. complete the import through the admin API.

The tenant admin key SHALL never reach the browser.

#### Scenario: Migration keeps everything
- **WHEN** a user with a funded escrow migrates
- **THEN** the account keeps its address, demo-dollar balance and escrow, runs the Next Gen implementation, and lists both passkeys as owners; Giano holds a credential bound to that address

#### Scenario: Admin key stays on the server
- **WHEN** the app's page and scripts are loaded
- **THEN** none of them contain the tenant admin key

### Requirement: After the move, the app uses Next Gen only through the connector SDK
After migration, the app SHALL reach the user's wallet only through `@appliedblockchain/giano-connector`, against the stock wallet origin. Connecting SHALL resolve to the migrated address. Releasing an escrow, funding a new escrow and sending demo dollars SHALL be `eth_sendTransaction` requests that the stock wallet signs with the new passkey and that the tenant sponsors. Funding SHALL take two requests, each started by its own click: allowing the escrow to take the amount, then funding it.

#### Scenario: Release the escrow through the SDK
- **WHEN** the migrated user connects through the SDK and releases the escrow
- **THEN** the escrow is completed, the freelancer received the amount, and the receipt names the sponsorship paymaster

#### Scenario: Fund a new escrow through the SDK
- **WHEN** the migrated user opens a new escrow, allows it to take the amount, then funds it, each in the Giano wallet
- **THEN** the escrow is funded, the account's balance drops by the amount, and both receipts name the sponsorship paymaster

#### Scenario: The old way stops working
- **WHEN** the migrated user tries a first-generation (EntryPoint v0.7) operation
- **THEN** it is refused with `AA23`

### Requirement: The app's sponsored contracts are on the tenant's allowlist
The app's backend SHALL add the demo token and each escrow it opens to the tenant's sponsorship allowlist on Devnet A, through Giano's tenant admin API, so that its users' Next Gen operations are sponsored.

#### Scenario: New escrow is sponsorable
- **WHEN** the backend opens an escrow
- **THEN** the tenant's allowlist for Devnet A includes the escrow's address

### Requirement: The app records every outcome
Every action SHALL be shown on the page and logged to the console with its outcome, including the transaction hash or the refusal, the EntryPoint it went through, and whether the signature carried the user-verification flag.

#### Scenario: Refusal is visible
- **WHEN** an operation is refused
- **THEN** the activity list shows the refusal with its reason, and the console logs it
