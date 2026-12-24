# Spec Delta

## Purpose

Defines the names of the RPC methods that Giano adds to the standard wallet interface, and what the wallet and the connector do with a method name they do not know.

## ADDED Requirements

### Requirement: Custom methods are in the giano_ namespace
Every RPC method that is not defined by an Ethereum standard SHALL be named `giano_*`. The signed read is `giano_signedCall`. The raw user-operation methods are `giano_prepareUserOperation`, `giano_signUserOperation` and `giano_sendSignedUserOperation`. Waiting for a receipt is `giano_waitForUserOperationReceipt`. The connector SHALL send these names only.

#### Scenario: Signed read through the connector
- **WHEN** a dApp calls `giano_signedCall` through the connector
- **THEN** the wallet asks the user to sign the read and returns its result

#### Scenario: Every custom method is in the method table
- **WHEN** the wallet's method table is listed
- **THEN** it contains each `giano_*` method, including `giano_waitForUserOperationReceipt` and `giano_getSignOutHandle`

### Requirement: The wallet accepts the former names for this major
For one major release the wallet SHALL treat `signed_eth_call`, `eth_prepareUserOperation`, `eth_signUserOperation`, `eth_sendSignedUserOperation` and `waitForUserOperationReceipt` as the same methods as their `giano_*` names, with the same grant and consent checks.

#### Scenario: A dApp on an earlier connector
- **WHEN** a dApp built on a connector of the previous major sends `eth_signUserOperation`
- **THEN** the wallet shows the same consent screen as for `giano_signUserOperation` and answers the same way

### Requirement: An unknown method is not forwarded to the chain
The wallet SHALL forward to the chain RPC only methods it lists as chain reads. Any other method name it does not know SHALL be refused with `4200` and SHALL NOT reach the node.

#### Scenario: A method the wallet does not know
- **WHEN** a dApp sends `giano_somethingNew` to a wallet that does not list it
- **THEN** the dApp receives `4200`, and no request is sent to the chain RPC
