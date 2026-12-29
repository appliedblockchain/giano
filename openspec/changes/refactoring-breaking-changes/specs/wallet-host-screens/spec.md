# Spec Delta

## Purpose

Defines how a wallet UI built on wallet-kit declares the request kinds it can render, so the host never hands it a request it would show as something else, and what a pending request carries.

## ADDED Requirements

### Requirement: The wallet UI declares the screens it renders
`createWalletHost` SHALL take `screens`, the list of request kinds the UI renders: `connect`, `transaction`, `sign`, `manage`, `invite`, `refusal`, `created`, `account-mismatch` and `pending-members`. The host SHALL raise a pending request only for a declared kind. The options `nameNewPasskeys`, `accountSelection` and `pendingMembers` SHALL NOT exist; `appPasskeyNames` stays, because it is not a screen.

#### Scenario: Stock wallet
- **WHEN** the stock wallet creates its host
- **THEN** it declares all nine screens and behaves as before

#### Scenario: Screens not given
- **WHEN** a UI calls `createWalletHost` without `screens`
- **THEN** the call fails with a message that lists the kinds

### Requirement: A request whose screen is not declared is refused or skipped
A method whose screen is not declared SHALL be refused with `4200`: `giano_inviteMember` without `invite`, `giano_openWalletManagement` without `manage`, the pending-members request without `pending-members`. A notice kind that is not declared SHALL be skipped: without `created` a connect returns without the naming step, without `account-mismatch` account hints are ignored, and without `refusal` a refused connect is answered with its error directly.

#### Scenario: Invite on a wallet that renders no invite screen
- **WHEN** a dApp sends `giano_inviteMember` to a wallet whose UI did not declare `invite`
- **THEN** the dApp receives `4200`, and no pending request is raised

#### Scenario: Connect on a wallet that renders no created screen
- **WHEN** a connect creates a wallet on a host that did not declare `created`
- **THEN** the connect returns the accounts without a naming step

### Requirement: A pending request is typed by its kind
`PendingRequest` SHALL be a union discriminated by `kind`. Each member SHALL carry its payload under a typed field (the connect offer, the calls of a transaction, the notice of a refusal, a created passkey or an account mismatch, the label of an invite), and only the actions that kind has. Consent kinds have `approve` and `reject`; notice kinds have `close`. A kind SHALL NOT expose an action that does nothing for it.

#### Scenario: A notice
- **WHEN** a UI receives a request of kind `refusal`
- **THEN** it reads the reason from the request's typed notice, and the only action is `close`

#### Scenario: A transaction
- **WHEN** a UI receives a request of kind `transaction`
- **THEN** it reads the calls without a cast, and the actions are `approve`, `reject` and `sessionEnded`
