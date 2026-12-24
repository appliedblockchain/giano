## 1. Check today's behaviour first

- [x] 1.1 Find out what "Continue" does for a new user during a sign-up, and record it in `design.md`. Verify with a test in
  `connect-choice.spec.ts`

## 2. Shared checks and provider

- [x] 2.1 Add `loginHintOf` and `connectPromptOf` to wallet-transport. Verify with `connect-hints.test.ts`
- [x] 2.2 Make `connectChoice: "new"` create an account when a session or an account is held, and keep both when the user
  cancels. Verify with `provider.test.ts` and `provider-injection.test.ts`

## 3. wallet-kit host

- [x] 3.1 Add the option `accountSelection`, `connect.selection` and `approveNewAccount`. Verify with
  `host-account-selection.test.ts`, which covers each row of the ticket's table
- [x] 3.2 Add the `account-mismatch` request, before the grant and with no event to the application. Verify in the same file

## 4. Connector

- [x] 4.1 Add the options `loginHint` and `prompt`, read at each connect. Verify with
  `create-giano-wallet-provider.test.ts`

## 5. Stock wallet

- [x] 5.1 Show the account, the three actions in the right order, and the headings. Verify in the browser tests
- [x] 5.2 Add the mismatch screen. Verify in the browser tests

## 6. Docs, tests and release

- [x] 6.1 Update the integration guide, the developer guide, the SDK spec and both READMEs
- [x] 6.2 Extend `connect-choice.spec.ts` and run the E2E suite
- [x] 6.3 Add a changeset
