# User stories and the end-to-end tests that protect them

Each story below is something a person does with Giano. Under it are the tests that fail when it
stops working. We rely on these tests to prove that the system works, so the list is checked in CI:
`node --test e2e/user-stories.test.mjs` fails when a test is missing from the list, when a listed
test no longer exists, and when a test is skipped.

- **A change adds or alters what someone can do:** add or update the test, and its line here, in the
  same pull request. A new story gets its own heading.
- **A test is renamed or moved:** change its line here.
- **A line is removed only when the story itself is gone,** and the pull request says so. Removing a
  line because its test fails hides a regression.

A line is the spec file under `tests/`, then the test's full title.

## A person using a wallet

### I create an account with a passkey and connect an application

- `byo-wallet.spec.ts` › connect through the BYO UI: distinct branding, pinned dApp origin, working ceremony
- `byo-wallet.spec.ts` › session resume answers eth_accounts without a popup
- `wallet-flow.spec.ts` › create wallet + connect through the popup pins the dApp origin
- `wallet-flow.spec.ts` › session resume answers eth_accounts without a popup
- `demo/passkey-created.spec.ts` › a device-only passkey is named on creation, and flagged as not backed up
- `demo/passkey-created.spec.ts` › a synced passkey says so, and skipping leaves it unnamed
- `demo/passkey-device-preference.spec.ts` › prefer-mobile: hinted ceremonies with guidance; enrollment stays unhinted
- `demo/passkey-device-preference.spec.ts` › browser-default: no hint and no guidance

### I choose which account an application gets

- `connect-choice.spec.ts` › a returning user on a fresh browser signs in with the passkey they hold, through 'Use a passkey I already have'
- `connect-choice.spec.ts` › a signed-out device that holds a passkey can still create a new wallet, through 'Create a new account'
- `connect-choice.spec.ts` › an app gives a name for its user: the screen shows it, the new passkey gets it, and wallet-api never does
- `connect-choice.spec.ts` › a new user signs up where someone else is signed in: the app asks to create, and they get their own account
- `connect-choice.spec.ts` › an app that gives no hint: continuing during a sign-up still gives the app the signed-in account
- `connect-choice.spec.ts` › the app expects another account: the user hears it before the passkey prompt, and again after a wrong passkey
- `connect-choice.spec.ts` › hints the wallet does not understand are ignored, and never block the connect
- `demo/app-sign-in.spec.ts` › signing out of the app alone leaves the Giano session to the next user, whose app refuses the account

### I change my mind, or fail the passkey check, and nothing happens

- `byo-wallet.spec.ts` › decline returns EIP-1193 4001
- `passkey-refusals.spec.ts` › stock wallet › closing the wallet window on the connect screen connects nothing, and connecting again works
- `passkey-refusals.spec.ts` › stock wallet › a person who fails the passkey check gets no account
- `passkey-refusals.spec.ts` › stock wallet › closing the wallet window on a transaction sends nothing
- `passkey-refusals.spec.ts` › stock wallet › a person who fails the passkey check cannot send or sign, and the owner still can
- `passkey-refusals.spec.ts` › byo wallet › closing the wallet window on the connect screen connects nothing, and connecting again works
- `passkey-refusals.spec.ts` › byo wallet › a person who fails the passkey check gets no account
- `passkey-refusals.spec.ts` › byo wallet › closing the wallet window on a transaction sends nothing
- `passkey-refusals.spec.ts` › byo wallet › a person who fails the passkey check cannot send or sign, and the owner still can
- `wallet-flow.spec.ts` › reject returns EIP-1193 4001

### I see what a transaction does before I approve it

- `transaction-display.spec.ts` › stock wallet: a described transfer leads with the intent and shows no raw calldata
- `transaction-display.spec.ts` › stock wallet: a plain value transfer is described in the chain currency without any mapping
- `transaction-display.spec.ts` › stock wallet: an unexplainable call shows the warning and the raw data, and nothing invented
- `transaction-display.spec.ts` › BYO wallet: the same transfer is described from its tenant's mapping, in its own rendering

### I send tokens and native currency, and exactly that amount moves

- `byo-wallet.spec.ts` › send transaction through the BYO consent screen → receipt
- `transfers.spec.ts` › stock: a token transfer moves exactly the amount shown, to the address shown
- `transfers.spec.ts` › byo: a token transfer moves exactly the amount shown, to the address shown
- `transfers.spec.ts` › a transfer of native currency moves exactly the amount shown, to the address shown
- `transfers.spec.ts` › a transfer of more than the balance moves nothing and is never reported as a success
- `wallet-flow.spec.ts` › send transaction: fresh popup silently restores, consent approve → receipt

### I approve several calls at once

- `batch-calls.spec.ts` › stock wallet › a sponsored two-call batch: both intents, one approval, one passkey assertion, status 200
- `batch-calls.spec.ts` › stock wallet › a batch of one call looks like a single transaction, and lands
- `batch-calls.spec.ts` › bring-your-own wallet › lists both calls of a batch, each with its own intent, under one confirmation
- `transfers.spec.ts` › a batch whose last call fails undoes the calls before it

### I sign messages, and the signature is worth something

- `byo-wallet.spec.ts` › personal_sign through the BYO sign screen
- `sign-in-message.spec.ts` › a matching sign-in message shows its statement, with the full message under Show details
- `sign-in-message.spec.ts` › a sign-in message for another domain shows a warning and the full message, and can be signed
- `sign-in-message.spec.ts` › a sign-in message whose URI names another host shows the full message with no warning
- `sign-in-message.spec.ts` › a plain message keeps the full view
- `signatures.spec.ts` › stock: a personal_sign signature verifies for this account and this message only
- `signatures.spec.ts` › stock: a typed data signature verifies, and not for a changed amount
- `signatures.spec.ts` › byo: a personal_sign signature verifies for this account and this message only
- `signatures.spec.ts` › byo: a typed data signature verifies, and not for a changed amount
- `wallet-flow.spec.ts` › personal_sign and typed data through consent
- `wallet-flow.spec.ts` › typed data sent as an object with BigInts is shown in full, never '[object Object]'

### I use the same account on several chains

- `multichain.spec.ts` › one passkey transacts on both chains with an IDENTICAL account address (MC-108)
- `multichain.spec.ts` › two providers over one wallet origin keep separate sessions and caches (MC-10)

### I manage the passkeys and addresses that control my wallet

- `sponsorship.spec.ts` › wallet management — Stock Wallet › sponsors adding a passkey with nothing about the wallet allow-listed
- `wallet-management.spec.ts` › the application opens the interface with no parameters and gets no owner data back (WM-39, WM-40)
- `wallet-management.spec.ts` › view: one credential on-chain, current session marked (WM-01, WM-10)
- `wallet-management.spec.ts` › rename a credential; the name persists (WM-07)
- `wallet-management.spec.ts` › add a passkey in the current session: two owners on-chain, address unchanged (WM-12, WM-14)
- `wallet-management.spec.ts` › add an externally-owned account: full address shown, then present on-chain (WM-24, WM-25, WM-26)
- `wallet-management.spec.ts` › remove a credential: gone on-chain; last owner cannot be removed (WM-27, WM-28)
- `wallet-management.spec.ts` › BYO Wallet: view, add and remove reachable through the tenant’s own interface (WM-61)
- `wallet-management.spec.ts` › an added external address can then sign for the wallet on its own, and a stranger cannot (WM-24, WM-26)
- `wallet-management.spec.ts` › an owner change applies on every chain where the wallet is deployed, and is skipped where it is not (WM-41, WM-44, WM-46)
- `wallet-management.spec.ts` › refusals and failures the user meets (PS-1 leftovers) › an address that already controls the wallet is refused before any passkey prompt
- `wallet-management.spec.ts` › refusals and failures the user meets (PS-1 leftovers) › a network that cannot be read is a failure, not a skipped chain, and the change is not reported complete
- `wallet-management.spec.ts` › refusals and failures the user meets (PS-1 leftovers) › a failure of wallet-api is shown in the Stock Wallet's own words, with the raw text in the console
- `wallet-management.spec.ts` › refusals and failures the user meets (PS-1 leftovers) › when sponsorship cannot be checked, nothing is prompted and the user is told to try again
- `wallet-management.spec.ts` › refusals and failures the user meets (PS-1 leftovers) › when saving the new passkey fails after it is added on-chain, the wallet says so and saves it on retry
- `wallet-management.spec.ts` › refusals and failures the user meets (PS-1 leftovers) › a passkey whose save failed can be saved later from the passkey list
- `wallet-management.spec.ts` › refusals and failures the user meets (PS-1 leftovers) › a rename that fails keeps the box open with the name typed, and says it was not saved

### I add another device to my wallet

- `multi-device.spec.ts` › one wallet, two devices › add a passkey from a second device: matching fingerprints, two owners on-chain, address unchanged (WM-18, WM-20, WM-21)
- `multi-device.spec.ts` › one wallet, two devices › the second device signs in to the same wallet, and its own passkey is marked current (WM-33, WM-10)
- `multi-device.spec.ts` › one wallet, two devices › the second device connects from the dApp and sends a sponsored transaction from the same wallet (WM-33, WM-34)
- `multi-device.spec.ts` › one wallet, two devices › the first device still signs after the second joins (WM-33)
- `multi-device.spec.ts` › one wallet, two devices › a declined fingerprint adds nothing, and the claim code cannot be used again (WM-21, WM-22, WM-23)
- `multi-device.spec.ts` › one wallet, two devices › the first device removes the second: gone on-chain, and the second device can no longer sign in (WM-27, WM-31)
- `multi-device.spec.ts` › one wallet, two devices › the second device removes its own passkey: gone on-chain, and it is signed out (WM-30)
- `multi-device.spec.ts` › one wallet, two devices › after joining, device B's session is its own passkey on the same wallet, and both devices list both passkeys by name (WM-07, WM-10, WM-33)
- `multi-device.spec.ts` › one wallet, two devices › device B logs out and signs in again: the same wallet, with its own passkey (WM-33)
- `multi-device.spec.ts` › one wallet, two devices › device B connects from the dApp straight after joining, without signing in on the wallet first (WM-33)
- `multi-device.spec.ts` › one wallet, two devices › an owner already removed by the other device is refused legibly, never with a bare revert (WM-29)
- `multi-device.spec.ts` › one wallet, two devices › a device that last used another wallet connects with the passkey it now holds, to the wallet it joined (WM-33)
- `multi-device.spec.ts` › one wallet, two devices › each passkey is named after the brand alone, never after the wallet it joins
- `multi-device.spec.ts` › one wallet, two devices › device A sees which device and browser a passkey was reported from, and each row says where it was added (PS-1)
- `multi-device.spec.ts` › one wallet, two devices › device B joins by scanning device A's QR code: the link opens the claim with the code filled in (PS-2)
- `multi-device.spec.ts` › one wallet, two devices › an expired or used pairing link is refused with a reason, like a typed code (PS-2, WM-23)

### I invite a member to my wallet, or join one

- `member-invites.spec.ts` › member invites (PS-3) › the admin invites, the member joins while the admin is away, the admin approves later, and the member signs in and transacts
- `member-invites.spec.ts` › member invites (PS-3) › an invite the admin cancelled cannot be used
- `member-invites.spec.ts` › member invites (PS-3) › a declined member is told so, and a spent link sets up no second passkey
- `member-invites.spec.ts` › member invites (PS-3) › a token means nothing on another tenant's wallet origin
- `member-invites.spec.ts` › member invites (PS-3) › with invites off, the app is refused before any screen
- `member-invites.spec.ts` › member invites (PS-3) › turning invites off stops an invite already open, until they are on again
- `member-invites.spec.ts` › member invites (PS-3) › with the fingerprint check off, neither side sees one, and only the admin's passkey adds the member (openspec invite-fingerprint-option)
- `member-invites.spec.ts` › member invites (PS-3) › the app opens the pending members (openspec pending-members-screen) › no one waiting: it says so, and an invite no one used does not count
- `member-invites.spec.ts` › member invites (PS-3) › the app opens the pending members (openspec pending-members-screen) › one waiting, admin signed out: they sign in, land on the review, and approve; the app learns nothing
- `member-invites.spec.ts` › member invites (PS-3) › the app opens the pending members (openspec pending-members-screen) › approved but not saved: the screen offers the save, never a second approval
- `member-invites.spec.ts` › member invites (PS-3) › the app opens the pending members (openspec pending-members-screen) › several waiting: each one is reviewed on its own, and declined or approved

### I sign out, and my session can be ended for me

- `app-sign-out.spec.ts` › signOut() ends the wallet session with no popup: the next person is asked to sign in
- `app-sign-out.spec.ts` › signOut() ends the wallet session also when the application leaves the page at once
- `app-sign-out.spec.ts` › disconnect() keeps the wallet session, and a signOut() after it still ends it
- `session-lifecycle.spec.ts` › sign out everywhere ends the session on the other device too
- `session-lifecycle.spec.ts` › a tenant admin revokes the user's sessions, and the wallet asks for a sign-in
- `session-lifecycle.spec.ts` › a session revoked while a transaction is on screen: the wallet says so, the app is told to reconnect, and reconnecting works

## A developer building an application

### I connect my application and get clear errors

- `multichain.spec.ts` › a dApp requesting an unserved chain is refused at connection time, with the served chains reported (MC-109)
- `multichain.spec.ts` › chain switching is refused with EIP-1193 4200, never silently ignored (MC-14)
- `multichain.spec.ts` › the wallet-api reports every chain and its health (MC-56)
- `multichain.spec.ts` › relaying to a chain the deployment does not serve is refused with the served list (MC-52)
- `wallet-flow.spec.ts` › popup-blocked path yields a typed error

### I send batches with standard tools

- `batch-calls.spec.ts` › stock wallet › viem's sendCalls and waitForCallsStatus work against the provider unchanged

### I learn Giano from the reference application

- `demo/demo-erc20.spec.ts` › default token: load, mint, transfer, and the no-permit path
- `demo/demo-private-token.spec.ts` › Devnet SD: the gateway refuses what the node answers
- `demo/demo-private-token.spec.ts` › stock: mint, signed read, transfer and the outsider view on Devnet SD
- `demo/demo-private-token.spec.ts` › byo: mint, signed read, transfer and the outsider view on Devnet SD
- `demo/demo-smoke.spec.ts` › preflight, connect, sponsored send, identity across chains
- `demo/operations.spec.ts` › Devnet A: sends, token calls, signatures, raw pipeline and authenticated read
- `demo/operations.spec.ts` › Devnet B: sends, token calls, signatures, raw pipeline and authenticated read
- `demo/operations.spec.ts` › chain controls, failure lab, revoke and reconnect
- `demo/operations.spec.ts` › wagmi and RainbowKit adapters connect, send, refuse chain switching and disconnect
- `demo/setup-checks.spec.ts` › an RPC that serves another network is named, and only that chain's check fails
- `demo/setup-checks.spec.ts` › a wallet origin that does not reach wallet-api is named
- `demo/setup-checks.spec.ts` › a deployment with an invalid configuration says which setting is wrong, and starts nothing
- `demo/setup-checks.spec.ts` › after a reload the user is still connected and their past operations are still listed

## A company running its own wallet (a tenant)

### I sponsor my users' transactions, within the limits I set

- `batch-calls.spec.ts` › stock wallet › a batch with one call no rule sponsors is refused whole: the refusal, the unexplained call, no approve control
- `deployed-contracts.spec.ts` › sponsorship of contracts deployed at run time (PS-4) › an allow-listed factory deploys an escrow under sponsorship, but a call to the escrow is refused until a rule names it
- `deployed-contracts.spec.ts` › sponsorship of contracts deployed at run time (PS-4) › a rule added for the predicted address before the deployment sponsors the first call, until it is removed or expires
- `sponsorship.spec.ts` › sponsored path — stock Wallet Origin app › debits the tenant for gas + fee + overhead and credits the fee to the treasury
- `sponsorship.spec.ts` › sponsored path — stock Wallet Origin app › shows that the fee is covered, and says so in the console
- `sponsorship.spec.ts` › pre-approval refusals — stock Wallet Origin app › refuses a contract that is not allow-listed
- `sponsorship.spec.ts` › pre-approval refusals — stock Wallet Origin app › refuses a function that is not allowed, with a different reason from the contract case
- `sponsorship.spec.ts` › pre-approval refusals — stock Wallet Origin app › refuses a transaction above the tenant's per-transaction cap
- `sponsorship.spec.ts` › pre-approval refusals — stock Wallet Origin app › sponsors a plain value transfer to self as wallet management
- `sponsorship.spec.ts` › pre-approval refusals — stock Wallet Origin app › refuses wallet management only once the tenant explicitly opts out
- `sponsorship.spec.ts` › pre-approval refusals — stock Wallet Origin app › falls back cleanly to the unsponsored path when sponsorship is switched off
- `sponsorship.spec.ts` › sponsored path — byo Wallet Origin app › debits the tenant for gas + fee + overhead and credits the fee to the treasury
- `sponsorship.spec.ts` › sponsored path — byo Wallet Origin app › shows that the fee is covered, and says so in the console
- `sponsorship.spec.ts` › pre-approval refusals — byo Wallet Origin app › refuses a contract that is not allow-listed
- `sponsorship.spec.ts` › pre-approval refusals — byo Wallet Origin app › refuses a function that is not allowed, with a different reason from the contract case
- `sponsorship.spec.ts` › pre-approval refusals — byo Wallet Origin app › refuses a transaction above the tenant's per-transaction cap
- `sponsorship.spec.ts` › pre-approval refusals — byo Wallet Origin app › sponsors a plain value transfer to self as wallet management
- `sponsorship.spec.ts` › pre-approval refusals — byo Wallet Origin app › refuses wallet management only once the tenant explicitly opts out
- `sponsorship.spec.ts` › pre-approval refusals — byo Wallet Origin app › falls back cleanly to the unsponsored path when sponsorship is switched off

### I manage my rules, texts, related origins and users' sessions through the API

- `tenant-admin-api.spec.ts` › a sponsorship rule decides what users can send: added, narrowed, removed, and logged
- `tenant-admin-api.spec.ts` › sponsorship settings refuse an edit made from an old copy, and keep a history
- `tenant-admin-api.spec.ts` › a published mapping puts the tenant's words on the review screen, until it is replaced or removed
- `tenant-admin-api.spec.ts` › a related origin is published on the wallet's own well-known document until it is removed
- `tenant-admin-api.spec.ts` › a tenant ends a user's sessions by wallet address, and another tenant cannot

### I check what I was charged

- `sponsorship.spec.ts` › accounting › a tenant can reconcile every charge against the chain
- `sponsorship.spec.ts` › accounting › every decision is recorded, refusals included

## A platform admin running Giano

### I bring a new tenant from nothing to its first user

- `platform-admin.spec.ts` › admin tenant administration › a suspended tenant stops resolving through its own wallet origin and returns on resume
- `platform-admin.spec.ts` › admin tenant administration › a tenant created at runtime resolves with no container restarted
- `tenant-onboarding.spec.ts` › a new tenant › goes from created to its first user's sponsored transaction, paid from its own balance, and out again
- `tenant-onboarding.spec.ts` › a new tenant › an application taken off the tenant's list can no longer open its wallet
- `tenant-onboarding.spec.ts` › a new tenant › with registration closed, only the tenant's own backend can start a sign-up
- `tenant-onboarding.spec.ts` › a new tenant › an edit made from an old copy is refused, and its identity can never change
- `tenant-onboarding.spec.ts` › a new tenant › an admin key stops working the moment it is revoked

### I manage tenants and admins in the console

- `operations-console.spec.ts` › the tenant list is searched and filtered, and the colour mode is kept over a reload
- `platform-console.spec.ts` › paymaster-admin › the registry shows the Tenant fixtures joined to the paymaster roster
- `platform-console.spec.ts` › paymaster-admin › a tenant is created, suspended and deleted from the console
- `platform-console.spec.ts` › paymaster-admin › on-chain follow-ups, edit and keys: register, disable, re-enable, rename, issue and revoke
- `platform-console.spec.ts` › paymaster-admin › a tenant is registered, funded and given a fee override from its page
- `platform-console.spec.ts` › paymaster-admin › member invites are turned on with their fingerprint check, which only an explicit choice turns off
- `platform-console.spec.ts` › paymaster-admin › a tenant's older history stays loaded across the console's refreshes
- `platform-console.spec.ts` › paymaster-admin › the Overview lists a tenant not registered on this chain by slug, linking to its page
- `platform-console.spec.ts` › paymaster-admin › Admins shows each admin's last sign-in, and ending another of your sessions signs it out
- `platform-console.spec.ts` › paymaster-admin › the Overview shows the chain's usage over the last seven days, from wallet-api
- `platform-console.spec.ts` › paymaster-admin › Health shows what wallet-api sees of each chain it serves
- `platform-console.spec.ts` › paymaster-admin › admins are added and removed from the console, but never yourself
- `platform-console.spec.ts` › paymaster-admin › a reload signs the admin out, and the session was never stored

### I run the paymaster from the console

- `operations-console.spec.ts` › a platform admin whose wallet has no role on the paymaster can read everything and write nothing
- `operations-console.spec.ts` › a user's settlement is found by account, and exported with the figures shown
- `paymaster-admin.spec.ts` › connect moves the wallet to the console's chain on its own, with nothing to click
- `paymaster-admin.spec.ts` › the wallet card names the account, the network and what that account may do
- `paymaster-admin.spec.ts` › a chain the wallet has never seen is added with the address published for wallets
- `paymaster-admin.spec.ts` › a wallet that will not add a network is answered with the details to add it by hand
- `paymaster-admin.spec.ts` › a write is signed by the connected wallet and lands on the chain
- `paymaster-admin.spec.ts` › the Paymaster tab fills Max from the treasury, and unlocking stake asks before anything is sent
- `paymaster-admin.spec.ts` › the Paymaster tab adds and removes a signing key, sets each parameter, withdraws a wei of fees and re-locks the stake with 0
- `paymaster-admin.spec.ts` › the Roles tab grants, rotates and revokes a role, each change landing on chain
- `paymaster-admin.spec.ts` › the Roles tab renounces the wallet's own role, says when it is the last holder, and grants it back
- `paymaster-admin.spec.ts` › Health says once that no timelock is configured, and names the implementation's release
- `paymaster-admin.spec.ts` › access › an anonymous visit shows only the sign-in view and reads nothing from the chain
- `paymaster-admin.spec.ts` › access › every chain read after sign-in goes to the platform relay with the session
- `paymaster-admin.spec.ts` › access › one session serves every tab, and signing out ends it
- `paymaster-admin.spec.ts` › access › disconnecting the wallet also ends the session it signed
- `paymaster-admin.spec.ts` › access › each tab has its own URL, which survives a reload and a fresh sign-in
- `paymaster-admin.spec.ts` › access › a tenant has its own URL, and an unknown path says there is no such page
- `paymaster-admin.spec.ts` › access › Stay signed in replaces a session about to end, keeping what was typed
- `paymaster-admin.spec.ts` › access › every tab fits a 390 px phone, with wide tables scrolling inside their own box
- `paymaster-admin.spec.ts` › access › the platform relay refuses a caller with no session, and the console proxies no RPC
- `paymaster-admin.spec.ts` › access › security headers are on every response, including config and assets

### I change what the service relays and signs with, and stop it in an emergency

- `operations-console.spec.ts` › the relay policy is edited, applies to the next user, and is put back, with a history
- `operations-console.spec.ts` › the sponsorship signer is checked before a switch, and users are still sponsored after it
- `operations-console.spec.ts` › pausing stops every new sponsorship, and unpausing starts them again

### I change protected settings through the timelock

- `timelock-console.spec.ts` › the Timelock tab says who proposes, cancels and executes, and what this wallet may do
- `timelock-console.spec.ts` › a role rotation is proposed as one batch, scheduled by the proposer and executed together
- `timelock-console.spec.ts` › a scheduled change is cancelled by the canceller and never executes
- `timelock-console.spec.ts` › Health checks the timelock: who else holds its roles, a delay below the published one, and the release
- `timelock-console.spec.ts` › Activity lists the admin events of the paymaster and its timelock, saying who did what

### I know that the service is healthy and solvent

- `sponsorship.spec.ts` › accounting › the invariant holds and the slack is unattributed rather than owed
- `sponsorship.spec.ts` › service availability › reports sponsorship health on /readyz
- `sponsorship.spec.ts` › service availability › exports the invariant and per-tenant balance metrics

## Everyone: safety and isolation

### Only the right credential opens each API route

- `api-access.spec.ts` › every route refuses a caller with no credential, except the ones listed as open
- `api-access.spec.ts` › a user's session opens no tenant admin route and no platform route
- `api-access.spec.ts` › a tenant's admin key opens no platform route, and a platform session no tenant admin route
- `api-access.spec.ts` › a web page cannot call the platform routes, even with a platform admin's session
- `api-access.spec.ts` › a user can neither see, rename nor remove another user's passkey
- `api-access.spec.ts` › platform sign-in accepts only a listed admin's own, unused, unaltered message
- `api-access.spec.ts` › the wallet's chain relay forwards reads for a known tenant, and nothing that writes

### One tenant never reaches another's users or money

- `sponsorship.spec.ts` › tenant isolation › a session from one tenant cannot obtain sponsorship from another
- `sponsorship.spec.ts` › tenant isolation › one tenant's admin key cannot read another's position
- `tenant-isolation.spec.ts` › tenant isolation › V8: the same authenticator yields distinct credentials and wallets per RP ID
- `tenant-isolation.spec.ts` › tenant isolation › V1: a forced externalUserId collision across tenants still yields two wallets
- `tenant-isolation.spec.ts` › tenant isolation › V5: tenant A's session token is rejected on tenant B's origin through the real proxies
- `tenant-isolation.spec.ts` › tenant isolation › V7: /.well-known/webauthn is Host-scoped — each tenant sees only its own origins
- `tenant-isolation.spec.ts` › tenant isolation › V12: full flows on both tenants against one backend, isolated end to end

### An application cannot take over a wallet

- `batch-calls.spec.ts` › stock wallet › a batch that hides a call to the wallet itself is refused before any consent screen
- `passkey-refusals.spec.ts` › stock wallet › an application cannot send calls for an account the user did not connect
- `passkey-refusals.spec.ts` › byo wallet › an application cannot send calls for an account the user did not connect
- `transfers.spec.ts` › an application cannot ask for a change to the wallet's own owners
- `wallet-flow.spec.ts` › hostile-origin message injection is ignored by the popup
- `wallet-flow.spec.ts` › ROR well-known is served on the wallet origin
- `wallet-flow.spec.ts` › security headers are on every wallet response, including config and assets

## Not covered end to end

- Idle session expiry and the limit on sessions per user: wallet-api's own tests, which can move time.
- Browsers other than Chromium, and real passkey providers: the virtual authenticator exists only there.
- A sponsorship signer held in a cloud key service: this stack signs with a local key.
- Contract upgrades and deployments: the contracts package's tests and the upgrade rehearsal.
