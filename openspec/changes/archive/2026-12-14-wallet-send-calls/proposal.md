# Proposal

## Why

An application that needs several calls to happen together, such as an escrow application's `approve` and then `fund` of a milestone escrow (PS-5), today asks the user for one popup and one passkey prompt per call, and the calls are not atomic. The account already executes a batch in one user operation (`executeBatch`), and sponsorship already decides a batch as a whole. What is missing is a standard way for an application to ask for a batch, and a review screen that a user can read before approving one. The only route to a batch today is `eth_signUserOperation`, whose consent screen shows the user operation as raw JSON.

EIP-5792 (`wallet_sendCalls`) is the standard request for this, and wagmi and viem already speak it. Without it, viem's `sendCalls` against Giano either fails or, with the application's opt-in fallback, sends one `eth_sendTransaction` per call and then never reports a status, because Giano answers with user operation hashes, not transaction hashes.

## What Changes

- The connector answers three EIP-5792 methods:
  - `wallet_sendCalls` opens the wallet popup;
  - `wallet_getCallsStatus` reads the status locally from wallet-api's public receipt route;
  - `wallet_getCapabilities` answers locally that the connected chain supports atomic batches.
  `wallet_showCallsStatus` is refused as unsupported (4200).
- The wagmi connector reports the `atomic` capability on connect instead of `{}`.
- The wallet origin (wallet-kit host) treats `wallet_sendCalls` as a transaction consent: the connection grant, the account restore and the self-call refusal apply to every call of the batch. The host checks the request before showing anything: the version, the chain, the sender, the batch size, contract creation and required capabilities.
- wallet-core executes an approved batch as one user operation (`executeBatch`), signed with one passkey prompt, and answers with the user operation hash as the batch id.
- The wallet runtime describes each call of a batch, and runs the sponsorship pre-flight once over the whole batch, exactly as it will be submitted.
- The stock wallet's review screen, and the bring-your-own reference wallet, show every call of a batch on one screen, each described, with one approve control. A call that cannot be described puts the "cannot explain" warning on the whole batch, naming the call.
- Sponsorship does not change. wallet-api already decodes every call of an `executeBatch` and refuses the whole operation when one call is not allowed. This change adds the end-to-end proof for batches.
- Out of scope:
  - application-supplied batch ids;
  - `wallet_showCallsStatus`;
  - the ERC-7677 `paymasterService` capability: sponsorship is the tenant's decision, never the application's;
  - a status store in wallet-api;
  - simulation of the batch before approval;
  - descriptions for contracts an application deploys at run time (per-address mapping aliases). Each of these is a follow-up.

## Capabilities

### New Capabilities
- `wallet-call-batches`: an application's request for an atomic batch of calls (EIP-5792): the methods the SDK and the wallet origin answer, how a request is checked, how a batch becomes one user operation, its id and status, and the capabilities reported.

### Modified Capabilities
- `wallet-transaction-review`: the kit describes every call of a batch, the review shows a batch as one screen of described calls with one approval, the unknown-call warning covers a batch, the approval waits for every description and for the batch's pre-flight, and the e2e suite proves the batch path, including a refused batch.

## Impact

- `packages/connector`: `thin/create-giano-wallet-provider.ts` (routing, local status and capabilities), `connector.ts` (capabilities on connect), tests.
- `packages/wallet-core`: `provider.ts`, a new `wallet_sendCalls` method reusing `submitUserOperation`; request types; tests.
- `packages/wallet-kit`: `host.ts` (consent methods, request checks), `self-calls.ts` (`wallet_sendCalls` calls), `requests.ts` (the calls of a transaction request), `runtimes.ts` (batch description and pre-flight), tests.
- `services/wallet-web`: `views/ReviewTransaction.tsx` and the sponsorship copy.
- `e2e`: the dApp fixture gains batch actions, the BYO wallet renders batches, and new Playwright tests cover them.
- Docs: `specs/WALLET-SDK-SPECS.md`, `specs/INTEGRATION.md`, `specs/TRANSACTION-SUBMISSION-FLOW.md`.
- Changesets for `giano-connector`, `giano-wallet-core` and `giano-wallet-kit` (minor).
- No contract, database, wallet-api or paymaster change.
