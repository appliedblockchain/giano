# Wallet import runbook (temporary)

> **Time-limited.** Wallet imports exist to move one client's first-generation Giano wallets to
> Next Gen Giano. They are not a general integration feature, and they are not offered to other
> tenants. When admins and engineers judge the migration done, the feature is removed by deploying a
> version of the Giano services without it (OpenSpec change `remove-wallet-import`). There is no
> switch to turn it off before then.

An import brings an existing account, such as a first-generation Giano account (EntryPoint v0.7)
upgraded in place to Next Gen, under a tenant's management. The account keeps its address, funds and
contracts. The user gets a new passkey for the tenant's wallet origin, and from then on signs in and
transacts like any other user.

wallet-api never takes the tenant's word that the account is a Giano wallet. It binds the address
only after the chain shows all of the following:
- the account is Giano's ERC-1967 proxy;
- it runs this chain's Next Gen implementation, on this chain's EntryPoint;
- it lists the new passkey as an owner.

The owner change is signed by the account's existing owner, outside Giano.

`demos/legacy-migration` is a runnable reference client for the whole flow, on the e2e stack.

## 1. The steps, in order

1. **Open the import (the tenant's backend, admin key).** `POST /v1/admin/wallet-imports` with
   `{ externalUserId, walletAddress, chainId, returnOrigin }`. `returnOrigin` must be one of the
   tenant's `allowedDappOrigins`. The response carries a single-use `claimCode`, valid for
   `WALLET_IMPORT_TTL_SECONDS` (default 10 minutes).
2. **Create the passkey (the wallet origin).** The tenant's page opens the wallet origin at
   `/?import=<claimCode>`. The stock wallet-web:
   1. calls `POST /v1/wallet-imports/claim` with `{ claimCode }` to get a registration challenge;
   2. creates the passkey, with user verification required;
   3. deposits it with `POST /v1/wallet-imports/claim/fill`;
   4. shows the key's fingerprint, and posts
      `{ type: "giano:wallet-import", walletAddress, chainId, x, y, fingerprint }` to its opener,
      addressed to `returnOrigin` so that only a page on that origin receives it.

   The deposit is inert: no credential, no session, no owner.
3. **Check the key (the tenant's backend).** Read the deposited key with
   `GET /v1/admin/wallet-imports/:id`, and check that it is the key the page is about to sign for.
   Show its `fingerprint` next to the confirm button, so the user can compare it with the one the
   wallet origin showed.
4. **Sign the upgrade (the tenant's app).** The account's current owner signs one operation:
   `executeBatch[addOwnerPublicKey(x, y), upgradeToAndCall(nextGenImplementation, "")]`. For a
   first-generation account this goes through EntryPoint v0.7, on the tenant's own v0.7 bundler;
   Giano's bundler serves v0.9 only. After it lands, the account accepts EntryPoint v0.9 operations
   only.
5. **Complete the import (the tenant's backend, admin key).**
   `POST /v1/admin/wallet-imports/:id/complete`. wallet-api reads the chain, then creates the user if
   needed and a credential bound to the imported address. It issues no session. A filled slot reads
   as completable for `WALLET_IMPORT_COMPLETE_WINDOW_SECONDS` (default 24 hours) and as `expired`
   after it, but it still completes once the chain shows the key as an owner: a late upgrade never
   strands the user. A retried completion answers with the same credential. Until completion, the
   wallet origin refuses to register a new passkey for the user (`409 import-in-progress`), so the
   user must not be asked to connect before this step.
6. **Sign in (the wallet origin).** The user signs in with the new passkey through the ordinary
   ceremony; for a dApp, that is `eth_requestAccounts` through the connector SDK. The session, the
   relay, the paymaster and sponsorship all act for the imported address.

## 2. Refusals

| Code | When |
| --- | --- |
| `401` | No admin key, or an unknown one |
| `422 unknown-chain`, `422 return-origin-not-allowed` | The chain is not served here, or `returnOrigin` is not an allowed dApp origin |
| `409 import-not-deployed`, `409 import-not-giano-proxy` | No account at the address on that chain, or the code there is not a Giano wallet |
| `409 import-already-bound` | A credential of the tenant is already bound to the address |
| `409 import-user-has-credential` | The user already has a Giano passkey: add a device to their wallet instead |
| `400 verification-failed` | The new passkey did not report user verification, or its response is invalid; the slot stays open |
| `409 import-already-filled`, `409 import-consumed` | The code was already used |
| `409 import-not-filled` | Completion before the wallet origin deposited a key |
| `409 import-not-upgraded`, `409 import-wrong-entry-point`, `409 import-key-not-owner` | Completion before the upgrade, or the owner addition, landed; the slot stays filled, so try again later |
| `410 import-expired` | Claim or fill of an expired slot, or completion of a slot that expired before a key was deposited; open a new import. A filled slot past its window still completes |
| `409 import-in-progress` | Registration on the wallet origin (options or verify) for a user whose import is open, or filled and inside its window: complete the import first |
| `503 chain-unavailable` | The chain could not be read; nothing changed |

## 3. What to know

- **The account works only on the chain it was deployed on.** Its address does not come from Giano's
  factory, so it cannot be deployed on another chain.
- **The previous owner stays an owner.** wallet-web shows it as an owner added outside the
  deployment, and the user can remove it. A first-generation passkey that never reported user
  verification can no longer sign once the account runs Next Gen. The new passkey proved user
  verification before it was added.
- **Every transition is audited** in the wallet-management log, keyed by the imported address:
  opened, filled, refused, completed and expired. The `import-completed` entry is written in the same
  transaction as the binding, and carries the user's external id, the chain, the credential, and the
  key with its fingerprint. It is the lasting record of the import: the `wallet_imports` table is
  dropped when the feature is removed.

## 4. Ending the migration

There is no deadline and no automatic completion check. Admins and engineers decide, with the
client, when the migration is done. Then:

1. **Agree what happens to users who did not move.** Their first-generation wallets keep working on
   the client's own stack. Once imports are removed, the only way to Giano is a new wallet and a
   manual transfer of funds and escrows.
2. **Look for imports in flight.** Slots still `open` or `filled` are lost with the feature. A
   `filled` slot whose upgrade already landed leaves an account whose new passkey is an owner on chain
   but has no credential in wallet-api. Complete or let those slots expire first.
3. **Deploy the removal** (`remove-wallet-import`): the routes, the import page, the table and its
   challenge kind go; imported credentials are ordinary credentials and keep working; the audit
   entries stay.
