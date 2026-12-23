# Spec Delta

## MODIFIED Requirements

### Requirement: Raw data is the last resort and is labelled as such
When the description is unknown, the review SHALL show a prominent warning that this transaction cannot be explained, the reason in plain words (no mapping for this contract and function, malformed call, or contract creation), the contract address and selector when known, and the raw value and calldata. The approve action SHALL remain available, because refusing would block legitimate but unmapped applications, but the user SHALL have seen the warning before any approve control is offered.

#### Scenario: Unmapped contract call
- **WHEN** the application requests a call to a contract and selector with no mapping
- **THEN** the screen shows the "This transaction cannot be explained" warning, the selector and contract, and the raw calldata, and no intent sentence

#### Scenario: Nothing readable is fabricated
- **WHEN** the description is unknown
- **THEN** the screen shows no decoded argument list or function name guessed from the calldata

### Requirement: One undescribed call warns about the whole batch
When any call of a batch is unknown, the review SHALL show the "cannot be explained" warning above the batch, naming each unknown call by its position, before any approve control. Each unknown call SHALL show its reason and raw data as an unknown single transaction does, and described calls SHALL still show their descriptions.

#### Scenario: Second call unmapped
- **WHEN** the second call of a three-call batch has no mapping
- **THEN** the warning above the batch names call 2, call 2 shows its raw data, and calls 1 and 3 show their intents
