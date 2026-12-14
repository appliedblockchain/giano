# wallet-transaction-review Specification

## Purpose

Defines what a wallet origin shows a user who is asked to approve a transaction: a human-readable account of the action first, the chain's own currency, and raw data only when nothing readable can be produced. Covers the kit-level description surface available to any wallet origin and the stock wallet's rendering of it.

## Requirements

### Requirement: The kit describes a transaction for its chain
Every per-chain wallet runtime SHALL offer a `describeTransaction` operation that takes the transaction request as received from the application and resolves to a description as defined by the `transaction-description` capability. It SHALL use the tenant's mappings for that chain fetched from the wallet service, merged with the library's built-in generic mappings, SHALL resolve token symbols and decimals through the runtime's own chain client, and SHALL name the chain's native currency from the chain's configuration (defaulting to ETH). It SHALL never reject: any failure degrades to a description with warnings, or to an unknown result.

#### Scenario: Tenant mapping applied
- **WHEN** the tenant has published a mapping for the target contract on the session's chain and the application sends a call it covers
- **THEN** the runtime resolves to a description whose source is the tenant mapping, with token amounts scaled and symbolled from chain reads

#### Scenario: Wallet service unreachable
- **WHEN** the mappings request fails or times out
- **THEN** the runtime still resolves, using built-ins only, and the description carries a warning that the application's mappings could not be loaded

#### Scenario: Token metadata read fails
- **WHEN** the token's `symbol` or `decimals` cannot be read within the timeout
- **THEN** the runtime still resolves, showing the unscaled amount with the token address and a warning

#### Scenario: Mappings are cached per runtime
- **WHEN** two transactions are reviewed on the same chain within the cache window
- **THEN** the mapping set is fetched once

#### Scenario: Available to bring-your-own origins
- **WHEN** a non-stock wallet origin built on the kit receives a transaction consent request
- **THEN** it can call `describeTransaction` on the request's runtime without talking to the wallet service itself

### Requirement: The review screen leads with the description
When the description is not unknown, the stock wallet's transaction review SHALL show, above everything else about the transaction: the intent sentence; the labelled fields in the mapping's order; the network name (already required by MC-80); the origin of the requesting application; and any native value in the chain's currency. Raw calldata SHALL NOT be shown for a described transaction; a collapsed "technical details" control MAY reveal contract address, function signature and calldata on demand.

#### Scenario: Described transaction
- **WHEN** the application requests an ERC-20 transfer covered by a mapping
- **THEN** the screen shows an intent such as "Send 10.5 USDC to 0x1234…abcd" and fields for amount and recipient, and shows no hex calldata by default

#### Scenario: Generic mapping is flagged
- **WHEN** the description's source is a built-in generic mapping
- **THEN** the screen shows the intent and a visible note that the wallet assumed a standard token interface for this contract and the application did not confirm it

#### Scenario: Full address on demand
- **WHEN** the user activates an address shown in short form
- **THEN** the full checksummed address replaces it, and activating it again restores the short form; the technical details also list every address field in full

#### Scenario: Native currency per chain
- **WHEN** the session's chain configures a native currency other than ETH
- **THEN** value fields use that currency's symbol, and "ETH" appears nowhere on the screen

### Requirement: Raw data is the last resort and is labelled as such
When the description is unknown, the review SHALL show a prominent warning that the wallet cannot explain what this transaction does, the reason in plain words (no mapping for this contract and function, malformed call, or contract creation), the contract address and selector when known, and the raw value and calldata. The approve action SHALL remain available, because refusing would block legitimate but unmapped applications, but the user SHALL have seen the warning before any approve control is offered.

#### Scenario: Unmapped contract call
- **WHEN** the application requests a call to a contract and selector with no mapping
- **THEN** the screen shows the "cannot explain this transaction" warning, the selector and contract, and the raw calldata, and no intent sentence

#### Scenario: Nothing readable is fabricated
- **WHEN** the description is unknown
- **THEN** the screen shows no decoded argument list or function name guessed from the calldata

### Requirement: Approval waits for the description and the sponsorship pre-flight
The approve control SHALL NOT be rendered until both the description has settled (described or unknown) and the sponsorship pre-flight has resolved as specified in WK-13 to WK-15. For a batch, every call's description SHALL have settled and the pre-flight SHALL have resolved for the whole batch. While a description is pending the screen SHALL indicate it is preparing the transaction summary.

#### Scenario: Description still loading
- **WHEN** the pre-flight has resolved as sponsored but the description has not settled
- **THEN** no approve control is shown and a loading indicator is

#### Scenario: Both settled
- **WHEN** the description has settled and the pre-flight permits approval
- **THEN** the approve control appears

#### Scenario: One call of a batch still loading
- **WHEN** the pre-flight has resolved as sponsored and two of a batch's three descriptions have settled
- **THEN** no approve control is shown

### Requirement: The end-to-end suite proves the description path
The e2e stack SHALL publish the demo ERC-20's mapping for every demo tenant on every chain at bring-up, through the admin API, so the demo never shows raw calldata for its own token. The Playwright suite SHALL assert, for the demo ERC-20 transfer, that the stock wallet's review shows a tenant-sourced intent sentence naming a transfer and no raw calldata by default, and that the bring-your-own wallet shows the same tenant-sourced intent in its own rendering; and, for a call nothing describes, that the raw data appears under the warning.

#### Scenario: Stock wallet
- **WHEN** the e2e dApp sends the demo ERC-20 transfer
- **THEN** the stock wallet's review shows a transfer intent sourced from the tenant's mapping and the raw-calldata element is absent

#### Scenario: BYO wallet
- **WHEN** the same transfer is reviewed in the bring-your-own wallet origin
- **THEN** its intent element is present, sourced from that tenant's mapping, and no generic-reading note is shown

#### Scenario: Unmapped call
- **WHEN** the e2e dApp sends a call no mapping describes
- **THEN** the stock wallet shows the cannot-explain warning with the raw data and no intent

### Requirement: The kit describes every call of a batch
Every per-chain wallet runtime SHALL offer an operation that takes the calls of a batch and resolves to one description per call, in order, each as `describeTransaction` would describe that call alone. It SHALL fetch the tenant's mappings once for the batch and SHALL never reject.

#### Scenario: Two described calls
- **WHEN** a batch holds a call to a tenant-mapped contract and an ERC-20 `approve`
- **THEN** the runtime resolves to two descriptions in the batch's order: the first sourced from the tenant's mapping, the second from the generic ERC-20 mapping

#### Scenario: Mappings fetched once
- **WHEN** a batch of three calls is described
- **THEN** the tenant's mapping set is fetched at most once

### Requirement: The kit pre-flights sponsorship for a batch
The runtime's sponsorship pre-flight SHALL accept the calls of a batch and ask about the one operation those calls make, encoded exactly as it will be submitted. It SHALL answer once for the whole batch, with the same states as for a single transaction.

#### Scenario: One answer for the batch
- **WHEN** the pre-flight runs for a batch of two calls
- **THEN** the sponsorship service is asked once, about callData that executes both calls

### Requirement: A batch is reviewed on one screen
The stock wallet SHALL show a batch on one review screen. The screen SHALL show:
- the number of calls;
- each call in order, numbered, with its own description as for a single transaction;
- the network and the requesting origin, once;
- the total native value, when any call carries value;
- one sponsorship status;
- one approve control and one reject control.

#### Scenario: Approve and fund
- **WHEN** an application sends a batch of an ERC-20 `approve` and a mapped call that uses it
- **THEN** the screen shows "2 calls", the intent of each call in order, one sponsorship status and one approve control

#### Scenario: Total value
- **WHEN** two calls of a batch carry native value
- **THEN** the screen shows their sum in the chain's currency

### Requirement: One undescribed call warns about the whole batch
When any call of a batch is unknown, the review SHALL show the "cannot explain" warning above the batch, naming each unknown call by its position, before any approve control. Each unknown call SHALL show its reason and raw data as an unknown single transaction does, and described calls SHALL still show their descriptions.

#### Scenario: Second call unmapped
- **WHEN** the second call of a three-call batch has no mapping
- **THEN** the warning above the batch names call 2, call 2 shows its raw data, and calls 1 and 3 show their intents

### Requirement: The end-to-end suite proves the batch path
The Playwright suite SHALL assert that a sponsored two-call batch from the e2e dApp shows both intents on one stock-wallet review, takes one passkey prompt, and reaches status 200 through `wallet_getCallsStatus`. It SHALL assert that a batch with one call no rule allows shows the refusal and no approve control, and that the bring-your-own wallet shows the batch's calls in its own rendering.

#### Scenario: Sponsored batch
- **WHEN** the e2e dApp sends a two-call batch whose calls the tenant's rules allow
- **THEN** the stock wallet shows both intents, the user approves once, and the dApp sees status 200 with one receipt

#### Scenario: Refused batch
- **WHEN** the e2e dApp sends a batch with one call to a contract no rule allows
- **THEN** the review shows the sponsorship refusal and no approve control

#### Scenario: BYO wallet
- **WHEN** the same sponsored batch is reviewed in the bring-your-own wallet
- **THEN** its rendering lists both calls' intents
