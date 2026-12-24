# Spec Delta

## Purpose

Defines the vocabulary shared by the management controller's flows (adding, removing and repairing owners, claiming, inviting and joining), so a wallet UI can render leaving, failing and finishing once for all of them.

## ADDED Requirements

### Requirement: Every flow step can be dismissed the same way
Every step of every management flow SHALL carry `type`, `step` and `dismiss()`. `dismiss()` SHALL leave the flow, and SHALL cancel a pending addition that is not settled, as leaving did before. The controller SHALL NOT have a separate `dismissFlow()`. The names `cancel` and `back` SHALL NOT be used for leaving.

#### Scenario: Leaving a claim-code step
- **WHEN** the user dismisses the add flow while its claim code is shown
- **THEN** the flow ends and the pending addition is cancelled on the server

#### Scenario: A flow the UI has no view for
- **WHEN** a UI receives a flow type it does not render
- **THEN** it can offer a working leave button from `dismiss()` alone

### Requirement: Declining a fingerprint stays a separate action
A step on which the user can say that a fingerprint does not match SHALL keep `decline()`, separate from `dismiss()`, and declining SHALL still record a fingerprint mismatch.

#### Scenario: Fingerprint mismatch on a second device
- **WHEN** the user declines at the fingerprint step of an addition started on another device
- **THEN** the addition is declined as a fingerprint mismatch, and the mismatch alert is raised as before

### Requirement: Error and done steps have one shape each
The `error` step of every flow SHALL carry `code`, `message` and an optional `retry()`. The `done` step of every flow that applies an owner change SHALL carry `ok`, the per-chain results and an optional refusal, under the same field names.

#### Scenario: One error view
- **WHEN** any flow reaches its `error` step
- **THEN** a UI can render it from `code`, `message` and `retry` without knowing the flow type

### Requirement: The current flow is part of the subscribed state
`ManagementState` SHALL carry the current flow, so one subscription tells a UI about every change. The controller SHALL NOT expose the flow through a separate getter.

#### Scenario: A flow starts
- **WHEN** the user starts adding a passkey
- **THEN** subscribers of the management state receive a state whose flow is the add flow
