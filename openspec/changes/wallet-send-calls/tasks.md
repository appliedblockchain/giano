# Tasks

## 1. wallet-core: execute a batch

- [x] 1.1 Add a shared batch-request checker (`version`, chain, `from`, size limit of 10, missing `to`, application `id`, required capabilities; EIP-5792 error codes per design D3), exported for wallet-kit. Verify with unit tests covering each refusal and the optional-capability pass-through.
- [x] 1.2 Add the `wallet_sendCalls` provider method: check the request, map calls to viem `Call`s, call `submitUserOperation`, answer `{ id: userOpHash }` (design D7). Verify with a unit test that a two-call request produces one `executeBatch` operation, one `signUserOperation` call and the operation hash as `id`.
- [x] 1.3 Add the request and response types to wallet-core's public types, and add a changeset (minor). Verify that `pnpm -F @appliedblockchain/giano-wallet-core typecheck` and `test` pass.

## 2. wallet-kit: consent, guards, description and pre-flight

- [x] 2.1 Add `wallet_sendCalls` to `OPERATION_METHODS` and read its calls in `self-calls.ts` (design D5). Verify with tests: a batch with a calldata self-call → `self-call`; a malformed `calls` → `unreadable`; a value-only self-transfer → `none`.
- [x] 2.2 In `host.ts`, treat `wallet_sendCalls` as a consent and account method, run the batch-request checker before consent, and raise a `"transaction"` consent carrying normalised `calls` (both methods). Verify with host tests: an origin with no grant → 4100 and no consent; wrong chain → 5710 and no consent; a self-call → refused before and after consent; an approved batch is forwarded with the pinned calls.
- [x] 2.3 Add `calls` to `PendingRequest` (`requests.ts`) and keep `params` unchanged for existing consumers. Verify that existing request-store tests pass and a new test reads `calls` for both methods.
- [x] 2.4 Add `describeCalls(calls)` to the runtime, sharing the mapping cache and describing each call as `describeTransaction` does (design D6). Verify with tests: order kept, mapping set fetched once for three calls, a failing fetch still resolves with warnings.
- [x] 2.5 Let `checkSponsorship` accept an array of calls and encode them with `account.encodeCalls`. Verify with a test that the sponsorship client receives `executeBatch` callData identical to what `submitUserOperation` would sign.
- [x] 2.6 Document the batch consent, `describeCalls` and the batch pre-flight in `specs/WALLET-SDK-SPECS.md` §3.1, §4 and §6, and add a changeset (minor). Verify that `pnpm -F @appliedblockchain/giano-wallet-kit typecheck` and `test` pass.

## 3. connector: EIP-5792 methods

- [x] 3.1 Route `wallet_sendCalls` through the popup, closing it when the request settles. Answer `wallet_getCapabilities` locally (design D8) and refuse `wallet_showCallsStatus` with 4200. Verify with provider tests that none of them reaches the read path.
- [x] 3.2 Implement `wallet_getCallsStatus` with one fetch of the receipt route and the D2 mapping (100 / 200 / 500, receipt status from the operation's `success`, the operation's logs). Verify with tests for no receipt, success, and an operation that reverted inside a successful bundle.
- [x] 3.3 Report `{ atomic: { status: "supported" } }` from the wagmi connector's `withCapabilities` connect. Confirm the `/embedded` and `/node` entry points route through the same provider, or wire them. Verify with a connector test.
- [x] 3.4 Document `wallet_sendCalls`, the status mapping, the batch limit, the `paymasterService` refusal and the `maxCostPerTxWei` note in `specs/INTEGRATION.md` and `specs/TRANSACTION-SUBMISSION-FLOW.md`, and add a changeset (minor). Verify that `pnpm -F @appliedblockchain/giano-connector typecheck` and `test` pass.

## 4. Wallet UIs: the batch review

- [x] 4.1 Render `calls` in `services/wallet-web/src/views/ReviewTransaction.tsx`:
  - the call count;
  - numbered call cards, each with its description or unknown block;
  - the total native value;
  - one sponsorship status;
  - the batch-level "cannot explain" warning naming unknown calls;
  - approval gated on every description and the batch pre-flight.

  A single transaction must look as it does today. Verify by running wallet-web's typecheck and tests, and by checking a two-call batch and a single call manually against the local stack.
- [x] 4.2 Make the sponsorship copy (`views/sponsorship-copy.ts`) say "these calls" for a batch. Verify with a copy test, or by visual check.
- [x] 4.3 Render a batch's calls in the BYO reference wallet (`e2e/wallet-byo/src/views.ts`), with each intent under its own test id. Verify that the BYO build typechecks.

## 5. End-to-end proof

- [x] 5.1 Add batch actions to the e2e dApp fixture (`e2e/dapp/main.ts`):
  - a sponsored two-call batch of demo ERC-20 calls;
  - a batch whose second call targets a contract no rule allows;
  - status display through `wallet_getCallsStatus`.

  Verify that the fixture builds.
- [x] 5.2 Add Playwright tests (`e2e/tests/batch-calls.spec.ts`):
  - the stock wallet shows both intents and needs one approval and one passkey assertion, and the dApp sees status 200;
  - the refused batch shows the refusal and no approve control;
  - a batch containing a self-call is refused before consent;
  - the BYO wallet lists both intents.

  Verify in CI's E2E job. Locally, run only `pnpm test:demo`, not the full suite.
- [x] 5.3 Add one test that viem's `sendCalls` plus `waitForCallsStatus` resolves against the stack (spec: "viem waits for the batch"), either in 5.2 or as a connector integration test. Verify that it passes in CI.

## 6. Integration checks

- [ ] 6.1 Run `node scripts/ci-local.mjs` on the branch and fix what it reports. Verify that the run is green.
- [x] 6.2 Run `openspec validate wallet-send-calls --strict`. Verify that it reports valid.

## Workflow follow-up

- Open the PR as a draft (`feat(wallet-kit,connector): wallet_sendCalls batches (PS-5)`), then suggest `/pr-pipeline finalize` once CI is green.
- Answer the integrator's sponsorship question in the PS-5 thread: a batch is sponsored whole or refused whole, already today.
- Follow-ups to ticket separately:
  - description aliases for contracts deployed at run time;
  - simulation before approval;
  - application-chosen batch ids and a status store;
  - a readable `eth_signUserOperation` review.
- Archive the change during finalize.
