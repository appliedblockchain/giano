# Spec Delta

## ADDED Requirements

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

## MODIFIED Requirements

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
