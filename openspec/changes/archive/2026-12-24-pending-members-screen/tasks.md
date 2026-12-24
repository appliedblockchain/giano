## 1. wallet-kit and connector

- [x] 1.1 Serve `giano_reviewPendingMembers` behind the host option `pendingMembers`, with no parameters and no result. Verify
  with `host.test.ts`
- [x] 1.2 Add `pendingInvitesKnown` to the management state. Verify with `controller.test.ts`
- [x] 1.3 Add `reviewPendingMembers()` to the connector. Verify with `create-giano-wallet-provider.test.ts`
- [x] 1.4 Open both wallet screens the same way in the connector: `4001` when the window closes, no timeout, and a second call
  that brings the window to the front. Verify with `create-giano-wallet-provider.test.ts`

## 2. Stock wallet

- [x] 2.1 Add the screen: direct review, list, no one waiting, could not be read, signed out. Verify in the browser tests
- [x] 2.2 Offer the save for a member approved on-chain but not saved. Verify in the browser tests

## 3. Docs, tests and release

- [x] 3.1 Add browser tests to `member-invites.spec.ts`: none, one with a signed-out admin, one
  approved but not saved, several
- [x] 3.2 Update the integration guide, the developer guide, the SDK spec, the management requirements and both READMEs
- [x] 3.3 Add a changeset
