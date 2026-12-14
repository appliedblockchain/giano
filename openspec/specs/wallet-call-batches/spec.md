# wallet-call-batches Specification

## Purpose

Lets an application ask the user to approve several calls at once, as one atomic batch (EIP-5792 `wallet_sendCalls`): one review, one passkey prompt, one user operation. Covers the methods the SDK and the wallet origin answer, how a request is checked, the batch's id and status, and the capabilities Giano reports.

## Requirements

### Requirement: The SDK routes the EIP-5792 methods
The connector's provider SHALL send `wallet_sendCalls` to the wallet origin, like `eth_sendTransaction`, and close the popup when it settles. It SHALL answer `wallet_getCallsStatus` and `wallet_getCapabilities` itself, without opening the popup. It SHALL refuse `wallet_showCallsStatus` with EIP-1193 4200. None of these methods SHALL reach the chain's RPC node.

#### Scenario: Sending a batch opens the wallet
- **WHEN** a connected application calls `wallet_sendCalls`
- **THEN** the wallet popup opens with the request, and closes once the request is answered

#### Scenario: Status and capabilities need no popup
- **WHEN** an application calls `wallet_getCallsStatus` or `wallet_getCapabilities`
- **THEN** the answer comes without opening the popup, and no request goes to the chain's RPC node

#### Scenario: Showing a status is unsupported
- **WHEN** an application calls `wallet_showCallsStatus`
- **THEN** the call fails with code 4200

### Requirement: Giano reports atomic batches as supported
`wallet_getCapabilities` SHALL answer, for the provider's own chain, `atomic: { status: "supported" }` and no other capability. It SHALL answer nothing for any other chain the application asks about. The wagmi connector SHALL report the same capabilities for each account when wagmi connects with capabilities.

#### Scenario: Own chain
- **WHEN** an application asks for the capabilities of the connected account on the provider's chain
- **THEN** the answer, keyed by that chain's hex id, is `{ atomic: { status: "supported" } }`

#### Scenario: Another chain
- **WHEN** an application asks only about a chain the provider is not bound to
- **THEN** the answer has no entry for that chain

#### Scenario: wagmi connect
- **WHEN** wagmi connects with `withCapabilities`
- **THEN** each account carries `{ atomic: { status: "supported" } }`

### Requirement: A batch request is checked before the user sees it
The wallet origin SHALL refuse a `wallet_sendCalls` request before showing any consent screen when:
- its `version` is not `2.0.0`;
- its `chainId` is not the session's chain (5710);
- its `from` names an account other than the connected one (4100);
- it has no call (-32602);
- it has more calls than the batch limit (5740);
- a call has no `to`, which would be a contract creation (-32602);
- it carries an application-chosen `id` (-32602);
- it marks a capability as required that Giano does not support (5700).

#### Scenario: Wrong chain
- **WHEN** a batch names a chain other than the session's
- **THEN** it is refused with 5710 and no consent screen is shown

#### Scenario: Too many calls
- **WHEN** a batch has more calls than the batch limit
- **THEN** it is refused with 5740

#### Scenario: A required capability Giano lacks
- **WHEN** a batch carries `paymasterService` without `optional: true`, at the top level or on a call
- **THEN** it is refused with 5700

#### Scenario: An optional capability is ignored
- **WHEN** a batch carries a capability marked `optional: true`
- **THEN** the capability is ignored and the batch goes on to consent

#### Scenario: Contract creation
- **WHEN** a call of the batch has no `to`
- **THEN** the batch is refused and no consent screen is shown

### Requirement: A batch obeys the account's existing guards
A `wallet_sendCalls` request SHALL need the origin's connection grant, like `eth_sendTransaction`. It SHALL restore the account from the session without a prompt when the popup lost it. It SHALL be refused when any call targets the account itself with calldata, both before consent and again after it.

#### Scenario: Not connected
- **WHEN** an origin with no connection grant calls `wallet_sendCalls`
- **THEN** it is refused with 4100 and no consent screen is shown

#### Scenario: A self-call hidden in a batch
- **WHEN** one call of a batch targets the user's own account with calldata
- **THEN** the whole batch is refused before any approve control is shown

### Requirement: An approved batch is one user operation
When the user approves a batch, the wallet SHALL submit every call, in the order given, as one user operation that executes them all or none. The user operation SHALL be signed with one passkey prompt. The calls SHALL be submitted exactly as the review screen and the sponsorship pre-flight saw them.

#### Scenario: Approve and fund
- **WHEN** the user approves a batch of an ERC-20 `approve` followed by a call that pulls the approved amount
- **THEN** one passkey prompt is shown, one user operation is submitted, and both calls take effect in the same transaction

#### Scenario: One call reverts
- **WHEN** one call of an included batch reverts
- **THEN** none of the batch's calls takes effect

### Requirement: The batch id is the user operation hash
`wallet_sendCalls` SHALL answer `{ id }`, where `id` is the hash of the submitted user operation. A refusal by the user SHALL answer 4001. A refusal of the operation by wallet-api or the bundler SHALL answer an error and no id.

#### Scenario: Submitted
- **WHEN** a batch is approved and accepted for relay
- **THEN** the application receives `{ id }`, with the user operation's hash as `id`

#### Scenario: Rejected by the user
- **WHEN** the user rejects the batch
- **THEN** the application receives error 4001

### Requirement: The batch status comes from the operation's receipt
`wallet_getCallsStatus` SHALL answer with `version: "2.0.0"`, the id, the provider's chain id and `atomic: true`. Status 100 SHALL mean no receipt yet, 200 that the operation succeeded, and 500 that it reverted. A receipt SHALL carry the bundle transaction's hash, block, gas used and the operation's own logs, and its status SHALL be the operation's success, not the bundle transaction's.

#### Scenario: Pending
- **WHEN** the operation has no receipt yet
- **THEN** the status is 100 and there are no receipts

#### Scenario: Confirmed
- **WHEN** the operation's receipt reports success
- **THEN** the status is 200, with one receipt whose status is `0x1` and whose transaction hash is the bundle transaction

#### Scenario: Reverted inside a successful bundle
- **WHEN** the bundle transaction succeeded but the operation reverted
- **THEN** the status is 500 and the receipt's status is `0x0`

#### Scenario: viem waits for the batch
- **WHEN** an application uses viem's `sendCalls` and then `waitForCallsStatus` against Giano
- **THEN** the wait resolves with the batch's receipt once the operation is included

### Requirement: Sponsorship covers a batch whole or not at all
A batch SHALL be sponsored only when every call is allowed by the tenant's sponsorship, and SHALL never be partly sponsored. When the pre-flight refuses a batch, the review SHALL say so and SHALL NOT offer approval.

#### Scenario: Every call allowed
- **WHEN** every call of a batch targets a contract and function the tenant's rules allow
- **THEN** the review says the application covers the fee, and the submitted operation is sponsored

#### Scenario: One call not allowed
- **WHEN** one call of a batch targets a contract no rule allows
- **THEN** the review shows the refusal for the whole batch and no approve control
