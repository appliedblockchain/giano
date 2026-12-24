# @appliedblockchain/giano-paymaster-sdk

Everything needed to read and administer a Giano sponsorship paymaster from outside the chain —
with the signer supplied by the caller, never by this package.

```ts
import { GianoPaymasterClient } from '@appliedblockchain/giano-paymaster-sdk';
import { createPublicClient, http } from 'viem';

const paymaster = new GianoPaymasterClient({
  address: '0x…',
  publicClient: createPublicClient({ transport: http(rpcUrl) }),
});

const overview = await paymaster.getOverview();
// → configuration, stake, solvency, every tenant with its balance, signers, role holders
```

## The signer boundary

The SDK takes a viem **wallet client**, not a key. It has no parameter that accepts a private key,
a mnemonic or a keystore, and it never constructs an account. The caller builds a wallet client
from whatever custody it actually uses and hands it over already able to sign:

```ts
// a browser extension                     // a script, or the management CLI
custom(window.ethereum)                    privateKeyToAccount(process.env.KEY)
// a hardware wallet, a KMS transport, a Safe — the SDK cannot tell the difference
```

That is what lets the same calls run in an admin browser tab and in an operations script. Reads
need no wallet at all; a client constructed without one throws `SignerRequiredError` on any write
rather than failing somewhere less obvious.

## What you can read

The tenant roster is an enumerable on-chain set, so **an overview needs no backend and no log
replay**:

| | |
| --- | --- |
| `getOverview()` | everything below, in one consistent snapshot |
| `getConfig()` | EntryPoint, default fee, overhead allowance, penalty bps, paused |
| `listTenants()` | every tenant with balance, deficit, effective fee, status |
| `hasOnChainRoster()` | whether the proxy has the on-chain roster; `false` only on one that predates it |
| `getTenant(id)` | one tenant — accepts a UUID or a `bytes16` id |
| `getSolvency()` | `Σ balances + treasury ≤ deposit`, evaluated |
| `getStakeInfo()` | deposit, stake, unstake delay, unlock time |
| `getSigners()`, `getRoleHolders()`, `getRolesOf(account)` | authority |
| `getHealth({ timelock })` | the checks `giano-doctor` runs, same thresholds |
| `getImplementation({ code })` | the proxy's implementation: `{ address, source, code? }` |
| `getSponsorships()`, `watchSponsorships()` | settled sponsorships in a window of blocks — see below |
| `getAdminEvents({ timelock })` | who changed a role, a fee, a parameter, a signer, the pause state, the code or a tenant, and the timelock's operations, in a window of blocks, newest first |
| `getTenantSlugs()` | the one field that needs logs — slugs are emitted, not stored |
| `assertDeployed()` | catches a wrong address or a wrong chain, in a sentence |

`getHealth()` is a pure function of an overview (`assessHealth`), so a UI can re-evaluate it
against data it already has, and it cannot disagree with the deployment gate.

Two checks need more than an overview, so `assessHealth(overview, context)` takes them:

- `timelock`: the timelock's address, its delays as read from it (`timelockDelays(await
  timelockClient.getConfig())`) and, optionally, the published delays from the deployment's profile.
  With it, the report checks that the timelock alone holds `ROLE_ADMIN`, `UPGRADER_ROLE`,
  `FEE_ADMIN_ROLE` and `WITHDRAW_ADDRESS_ADMIN_ROLE`, and that no delay is below its published
  value. Without it, one warning says no timelock is configured. The paymaster cannot name its
  timelock, so this is the caller's to pass.
- `implementation`: the implementation's address, runtime code and source
  (`getImplementation({ code: true })`), matched to a contracts release. Code that is no release
  fails. `getHealth()` reads it itself.

`getImplementation()` is the one read of the implementation. It returns the address from the
ERC-1967 slot with `source: "slot"`, or, on an RPC that refuses `eth_getStorageAt`, from the proxy's
latest `Upgraded` event with `source: "logs"`, which health reports as not verified. An empty slot
is returned as the zero address, not thrown: the address is then not a UUPS proxy, and health fails
that check. The code is read only with `code: true`, so a caller that polls the address fetches the
code, the size of a contract, only when the address changes.

`listTenants()` reads the on-chain roster. On a proxy that predates it (`hasOnChainRoster()` is
`false`: the contract answers that `tenantCount` does not exist) the roster is rebuilt from
`TenantRegistered` logs, which covers one window of blocks. Any other failure of the roster read,
such as an unreachable RPC, is thrown by both, so a caller never shows part of the roster as the
whole of it.

### The reads that are windows

`getSponsorships()`, `getTenantSlugs()` and `getAdminEvents()` are the exceptions. A settlement or a
change is only ever an event, and a slug is emitted rather than stored, so none can be a view call.
Each therefore reads **one
window of blocks ending at the head** (one `eth_getLogs` per contract) — not the whole history — and
returns the window it read:

```ts
const page = await paymaster.getSponsorships();
page.records;                      // settlements in [page.fromBlock, page.toBlock]
page.older;                        // the window before it, or undefined at genesis

// step further back until you have enough
let all = [...page.records];
for (let p = page; all.length < 100 && p.older; ) {
  p = await paymaster.getSponsorships({ range: p.older });
  all = [...p.records, ...all];
}
```

Hosted RPCs cap the span one query may cover — Base Sepolia answers anything wider with
`eth_getLogs is limited to a 10,000 range` — so reading a contract's whole history means walking it
a window at a time, and that walk lengthens by about five windows a day on a two-second chain. A
reader built that way takes 2s against a week-old deployment, 43s at six months, and is refused
outright before two years. A window costs the same forever.

The span narrows on its own if your node's cap is tighter than the default, and the client keeps
what worked, so `logWindow` is worth setting only to skip that one discovery round trip.

For slugs specifically, remember what you find. Registrations are append-only and a slug is never
revised, so a long-lived caller that polls faster than a window is wide observes every registration
as it lands and can keep its own accumulated map — which is what stops a tenant registered before
the current window from losing its label on every refresh.

```ts
const { slugs, older } = await paymaster.getTenantSlugs();          // this window's registrations
const one = await paymaster.getTenantSlugs({ tenantId, range: older }); // hunt one, filtered by the node
```

`listTenants({ withSlugs: true })` folds labels in for you, but it cannot tell you which blocks they
came from — call `getTenantSlugs` yourself when that matters.

## What you can write

Every write is **simulated before it is signed**, which is where the legible failure comes from: a
missing role costs nothing to discover and arrives as a typed error naming the role, rather than as
a reverted transaction and an ABI trace.

```ts
try {
  await paymaster.withdrawFees(to, parseEther('1000'));
} catch (error) {
  // ExceedsTreasuryError: cannot withdraw 1000 ETH: only 0 ETH has accrued to the treasury.
  // The cap is deliberate — without it this path would reach tenant funds.
}
```

| Role | Calls | |
| --- | --- | --- |
| — (anyone) | `depositFor` | |
| the tenant's own withdrawal address | `withdrawTenant` | |
| `TENANT_ADMIN_ROLE` | `registerTenant`, `setTenantEnabled` | |
| `WITHDRAW_ADDRESS_ADMIN_ROLE` | `setTenantWithdrawAddress` | timelocked |
| `FEE_ADMIN_ROLE` | `setDefaultFee`, `setTenantFee` | timelocked |
| `FEE_COLLECTOR_ROLE` | `withdrawFees` | |
| `SIGNER_ADMIN_ROLE` | `addSigner`, `removeSigner` | |
| `PARAM_ADMIN_ROLE` | `setPostOpGasAllowance`, `setPenaltyBps` | |
| `PAUSER_ROLE` | `pause`, `unpause` | |
| `STAKE_ADMIN_ROLE` | `addStake`, `unlockStake`, `withdrawStake` | |
| `ROLE_ADMIN` | `grantRole`, `revokeRole` | timelocked |
| `UPGRADER_ROLE` | `upgradeToAndCall` (via the deploy CLI or a proposal) | timelocked |

Writes return `{ hash, wait() }` rather than blocking until confirmation, so a UI can show
"submitted" before it shows "confirmed".

`ROLE_DESCRIPTIONS` carries what each role may and — the half that matters — may **not** do, and
whether it is `timelocked`.

## The timelock

On a handed-off deployment the **timelocked** roles above are held by a `GianoTimelock` alone
(G9; the policy is `timelock.ts` in `@appliedblockchain/giano-contracts`, re-exported here). Their
functions are not sent from a key: they are *proposed* to the timelock, wait out a public delay
— each function has its own — and are then *executed*. A direct call from a key that lacks the role
fails with `MissingRoleError`, whose `timelocked` flag and message say to propose it instead.

`GianoTimelockClient` does the proposing and reading without anyone hand-encoding calldata:

```ts
const timelock = paymaster.timelock('0x…');           // or new GianoTimelockClient({ address, paymaster, publicClient })

await timelock.getConfig();                             // minDelay, each timelocked function's delay, executors open?, roles held
const proposal = await timelock.proposeSetDefaultFee(parseEther('0.0002'));
proposal.id; proposal.delay; proposal.readyAtIfScheduledNow;
proposal.schedule; proposal.execute; proposal.cancel;  // calldata for the timelock
timelock.safeBatch(proposal);                           // the Safe Transaction Builder file that schedules it

const { operations } = await timelock.getOperations({ windows: 10 });
// each: id, calls (decoded: "set the default fee to 0.0002 ETH"), delay, state, readyAt
await timelock.withWallet(walletClient).executeOperation(operations[0]); // once ready
```

| | |
| --- | --- |
| `proposeSetDefaultFee`, `proposeSetTenantFee`, `proposeSetTenantWithdrawAddress`, `proposeGrantRole`, `proposeRevokeRole`, `proposeUpgrade` | one proposal each; `propose(calls)` for anything else or a batch |
| `getOperations({ windows })` | operations from `CallScheduled` / `CallSalt` / `CallExecuted` / `Cancelled`, with state (`waiting`, `ready`, `done`, `cancelled`) and ETA |
| `executeOperation(op or id)` | rebuilds the call from its logs and executes it |
| `schedule(proposal)`, `cancel(id)` | for a proposer that is a key — a devnet or a test |

The delay is read from the timelock (`getDelay` / `getBatchDelay`), never from a profile, and a
proposal asking for less is refused before anyone signs. The salt is random by default, because a
second proposal of the same change under the same salt would be the same operation id; pass
`{ salt }` to reproduce one. Nothing here assumes the proposer signs in this process — in
production it is a Safe, which is what `safeBatch` is for.

Operations come from logs, so `getOperations` reads windows of blocks like every other log read
(below). One query per window covers all four events; an operation's scheduling is at least its
delay older than its execution, so a list meant to show what is pending should read back at least
the longest delay. `executeOperation` executes from any key, which works where the timelock's
executors are open (`getConfig().executorsOpen`); otherwise the executor Safe sends
`proposal.execute`.

## Tenant ids

The contract keys tenants by `bytes16`; the backend uses the tenant's UUID directly, so there is no
second identifier to keep in step. Every method accepts either spelling.

```ts
toTenantId('3f2504e0-4f89-11d3-9a0c-0305e82c3301'); // → '0x3f2504e04f8911d39a0c0305e82c3301'
toTenantUuid('0x3f2504e04f8911d39a0c0305e82c3301'); // → '3f2504e0-4f89-…'
```

Anything that is not one of those two spellings is rejected: an id that parsed by accident would
address a *different* tenant, and the contract would report that only as `UnknownTenant`.

## The walkthrough

`demo/cli.ts` runs every use case against a real chain, printing what it is about to do, why the
contract behaves that way, and the exact call — then the result. It is meant to be read alongside
the output.

```bash
pnpm paymaster:demo                    # from the repo root; every step
pnpm paymaster:demo --list             # step names
pnpm paymaster:demo --step errors      # just the refusals
```

On a local devnet it writes by default; anywhere else it explains each write instead unless you
pass `--write`. Its flags are its own: `--rpc`, `--paymaster`, `--private-key`
(`PAYMASTER_PRIVATE_KEY`, else anvil's key 0 on chain 31337), `--step`, `--list`, `--write` and
`--read-only`; it refuses any other. It needs a deployed paymaster — see `packages/contracts` for `deploy:cli core`
and `provision:paymaster`.

## The management CLI

`giano-paymaster` is the same client behind a command line, for development and operations.

```bash
pnpm paymaster status                  # config, funds, solvency, roster
pnpm paymaster health                  # exits non-zero on any failure — usable as a gate
pnpm paymaster tenants
pnpm paymaster stake show              # a read: no key needed
pnpm paymaster treasury show
pnpm paymaster fund <tenant-id> 0.5 --yes
pnpm paymaster roles
pnpm paymaster help
```

Each command has one meaning. A command that both shows and changes something takes a subcommand,
and never reads or writes by how many arguments it was given:

| Command | Reads | Sends |
| --- | --- | --- |
| `stake` | `stake show` | `stake add <eth> <unstake-delay-seconds>` |
| `treasury` | `treasury show` | `treasury withdraw <to> <eth>` |
| `set-fee` | | `set-fee default <eth>`, `set-fee tenant <tenant-id> <eth>`, `set-fee clear <tenant-id>` |
| `timelock` | `timelock status`, `timelock pending` | `timelock execute <id>` |

A read needs no key. The forms these replaced (`stake <eth> <delay>`, `treasury <to> <eth>`,
`set-fee <eth>`, `set-fee <tenant-id> <eth>`, `set-fee <tenant-id> --clear`, and a bare `stake` or
`treasury`) exit non-zero and name the new form.

Signing is by raw EOA private key (`--private-key`, `PAYMASTER_PRIVATE_KEY`, or anvil's key 0 on
chain 31337), which is a **development affordance**: a key on a command line is in your shell
history and your process table. The CLI warns when signing against a non-local chain.

A command that sends a transaction sends it only with `--yes` or after a yes at its prompt, which
shows the chain, the paymaster and the signer. Without a terminal to ask at, it needs `--yes`.
`--json` prints machine-readable output for scripting and does **not** confirm a write: a script
passes `--json --yes`.

A flag the command does not define is refused by name before any request is sent, so a mistyped
`--yse` is an error and not a write without confirmation. The global flags, and the one
environment variable each reads:

| Flag | Environment | |
| --- | --- | --- |
| `--rpc <url>` | `RPC_URL` | default `http://localhost:8545` |
| `--paymaster <0x..>` | `SPONSORSHIP_PAYMASTER_ADDRESS` | else the contracts registry |
| `--private-key <0x..>` | `PAYMASTER_PRIVATE_KEY` | else anvil key 0 on chain 31337 |
| `--timelock <0x..>` | `PAYMASTER_TIMELOCK` | the paymaster's `GianoTimelock` |
| `--timelock-delays <list>` | `PAYMASTER_TIMELOCK_DELAYS` | published delays for `health`, `minDelay=5m,…` |
| `--json` | | machine-readable output; it does not confirm a write |
| `--yes` | | send without asking |

`PAYMASTER_TIMELOCK` and `PAYMASTER_TIMELOCK_DELAYS` are the names `giano-doctor` reads. The former
names `DEPLOYER_PRIVATE_KEY`, `GIANO_PAYMASTER_TIMELOCK` and `GIANO_PAYMASTER_TIMELOCK_DELAYS` are
not read: if one is set, the CLI and the walkthrough exit non-zero and name its replacement, so a
key under the old name is not passed over without a word.

The timelocked commands — `set-fee`, `set-withdraw-address`, `grant`, `revoke` and `upgrade` — take
`--timelock <address>` (or `PAYMASTER_TIMELOCK`). With it they **send nothing and need no
key**: they print the proposal — operation id, delay, when it would be ready, and the schedule,
execute and cancel calldata — and `--safe-json <file>` writes the Safe Transaction Builder batch that
schedules it. `--salt` reproduces a proposal, `--delay 2d` lengthens one. Without `--timelock` they
send directly, which works only where the key still holds the role (a devnet); a key without it is
told the action is timelocked and to pass `--timelock`.

```bash
pnpm paymaster set-fee default 0.0002 --timelock 0x… --safe-json schedule.json
pnpm paymaster set-fee tenant <tenant-id> 0.0003 --timelock 0x…
pnpm paymaster set-fee clear <tenant-id> --timelock 0x…
pnpm paymaster timelock status --timelock 0x…            # minDelay, each function's delay, roles held
pnpm paymaster timelock pending --timelock 0x…           # waiting and ready operations with their ETA (--all, --windows <n>)
pnpm paymaster timelock execute <id> --timelock 0x… --yes   # rebuild from the logs and execute; needs a key
```

## See also

- `services/paymaster-admin` — the Platform Admins' console, built on this package
- `packages/contracts/scripts/doctor.ts` — the deployment gate whose checks `getHealth()` mirrors
- `packages/wallet-core`'s `paymaster/` — the *other* paymaster surface: the ERC-7677 client a
  wallet uses to request sponsorship. Unrelated to administering the contract.
