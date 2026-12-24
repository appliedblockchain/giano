# @appliedblockchain/giano-contracts

Giano smart wallet contracts. The published npm package ships the wagmi-generated ABIs
(`generated.ts`), the per-chain deployed address registry (`addresses.ts`), the release code
fingerprints with `releaseOf` (`release-code.ts`) and the Solidity sources. Consumers never need
solc, Foundry or the submodules.

```ts
import { getGianoDeployment, releaseOf } from '@appliedblockchain/giano-contracts';

// Addresses are per chain: always ask the registry for the chain you are on.
const { factory, entryPoint } = getGianoDeployment(chainId);
// Which release the code at an address is, wherever it sits (undefined: not Giano's).
const release = releaseOf('GianoSmartWalletFactory', await client.getCode({ address: factory }));
```

## Installing from GitHub Packages

The package is published to GitHub Packages under the `@appliedblockchain` scope:

```ini
# .npmrc — project-level, in the consuming app
@appliedblockchain:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${GITHUB_TOKEN}
```

> **Scope caveat:** routing the whole `@appliedblockchain` scope to GitHub Packages means the
> same project can no longer fetch the *public* `@appliedblockchain/silentdatarollup-*` packages
> from npmjs. Those are devDependencies of this repo only and are never required by consumers of
> the published Giano packages. If you do need both in one project, override per-install with
> `npm_config_@appliedblockchain:registry`.

## Entry points

The package has five entry points. Import the narrow one when you can: `addresses` and `chains`
load no ABI.

| Import | What it has |
|---|---|
| `@appliedblockchain/giano-contracts` | The curated list: the ABIs, addresses, chain schemas and helpers that Giano's own packages and the documented integrations use |
| `@appliedblockchain/giano-contracts/abis` | Every generated ABI |
| `@appliedblockchain/giano-contracts/addresses` | `gianoAddresses`, `getGianoDeployment`, `GianoDeployment`, `ENTRYPOINT_V09_ADDRESS` |
| `@appliedblockchain/giano-contracts/chains` | The chain descriptor schemas and types, `validateChainList`, `defaultChainName` |
| `@appliedblockchain/giano-contracts/timelock` | The paymaster's timelocked operations, roles and delay checks |

```ts
import { getGianoDeployment } from "@appliedblockchain/giano-contracts/addresses";
import { gianoSmartWalletAbi } from "@appliedblockchain/giano-contracts/abis";
```

The root entry point exports a fixed list of names, pinned by `deploy/exports.test.ts`. A name that
is not in it is not part of the package's interface, even when a source file exports it: import it
from its subpath, or ask for it to be added.

## Addresses

Every Giano contract is deployed with **CREATE3 through [CreateX](https://github.com/pcaversaccio/createx)**
(`0xba5Ed099633D3B313e4D5F7bdc1305d3c28ba5Ed`, on most EVM chains). Its address is a pure function
of two inputs, a **deployer** EOA and a **label** (`deploy/create3.ts`):

```
salt    = deployer (20 bytes) ‖ 0x00 ‖ keccak256(label)[0:11]
address = CreateX CREATE3(keccak256(bytes32(deployer) ‖ salt))
```

No bytecode, compiler setting or constructor argument enters an address, so a new release or
toolchain never moves one.

- **One canonical deployer per network class.** Every chain profile declares its class, `mainnet`
  or `testnet` (`deploy/chains/*.json`); devnet chains (31337/31338/31339) are `local`. `deploy/config.ts`
  names one deployer per class (`DEPLOYERS`). Every chain of a class gets the same **deterministic
  addresses**, CREATE3 of the Canonical Deployer and the label, so all mainnets share one set and all
  testnets another. The two keys are independent, so a compromised testnet key never touches
  mainnet. A class whose deployer is `null` (not chosen yet) can be planned but never signed for.
- **The local deployer never changes.** Devnet chains impersonate a fixed placeholder (`0x…dEaD`)
  with no key, so the devnet, the e2e state and CI do not move when a real deployer is set.
- **Permissioned salt.** CreateX honours a salt whose first 20 bytes are the sender only from that
  sender. Nobody else can occupy a deterministic address, and a key other than the Canonical Deployer
  lands on its own addresses, never on the class's.
- **Per-chain overrides.** A profile can override single contracts (`addresses`: `walletImplementation`,
  `factory`, `paymasterImplementation`, `paymasterProxy`, `timelock`) when the contract already exists
  on that chain elsewhere. An override is verified and recorded, never deployed; contracts that
  depend on it use it. It is a **deviation**, and so is a run signed by another key: the deployment
  record keeps every deviation, and on a mainnet each one needs a typed confirmation.
- **Fixed labels.** `giano.wallet.impl`, `giano.factory`, `giano.paymaster.impl`,
  `giano.paymaster.proxy` (plus `giano.test.*` fixtures for local chains and testnets). A user's
  wallet address is the factory's CREATE2 of the implementation address and the owners, so it is
  the same on every chain one deployment serves; testnet and mainnet addresses differ.
- **Versioned labels for upgrades.** A label can be used once per chain. A newer implementation on
  a chain that already has one is deployed as an upgrade target, `giano.paymaster.impl@v2`, and the
  paymaster proxy (UUPS, and every user's account) moves to it.
- **Addresses do not prove code; fingerprints do.** Nothing compares an address with a constant.
  Each release publishes, per contract, a **fingerprint**: the hash of its runtime code with the
  immutables masked (`release-fingerprints.ts`, `pnpm gen:releases`). `releaseOf(contract, code)`
  says which release the code at any address is. The immutables are then checked against the chain's
  own addresses: the factory's `implementation()` is the registered wallet implementation, and the
  paymaster proxy's implementation slot holds paymaster release code. `deploy/immutable-checks.ts`
  lists every immutable and its check; a release that adds an unchecked one fails the tests.

`addresses.ts` (`getGianoDeployment(chainId)`) is the only source of a chain's addresses. It is
generated from the deployment records and `address-overrides.json`.

## Releases

The deploy CLI deploys **releases**, never a fresh build. `releases/<vN>/` holds:

- `release.json`: the creation code of every deployable contract and the compiler identity.
- `standard-input.json`: the exact solc standard-JSON input (sources, settings, remappings).

```bash
pnpm release:status    # which contracts differ from the latest release
pnpm release:cut v2    # build with Foundry and freeze releases/v2 (refuses an existing version)
pnpm release:verify    # recompile every release with plain solc and check it reproduces
```

Releases are immutable. A contract change is a new release; deploying it to an existing chain is an
upgrade (versioned label), deploying it to a new chain uses the fixed labels. `release:verify`
makes a release independent of Foundry: anyone can rebuild it from its input with the solc it names.

## Deploying

Adopt a public chain with the guided wizard, `pnpm contracts:deploy` from the repository root
([`deploy/contracts/README.md`](../../deploy/contracts/README.md)). It plans, shows every deviation,
asks for the confirmations, deploys, verifies and records. The low-level CLI (`deploy/cli.ts`)
underneath is idempotent: a contract already at its address is checked against the release
fingerprints and recorded, never redeployed. It cross-checks its address math against CreateX
before every deploy.

**The canonical deployer keys** are two development-team keys, mainnet and testnet, kept in
1Password and outside ABIP-8 scope: a deployer only places contracts at addresses, and holds no
role or funds on them once deployment ends ([`docs/key-ceremony.md`](../../docs/key-ceremony.md)
names the items). Load the key for the chain's class from its 1Password item into the deploying
shell's environment only; never write it to a file in the repository or to a client's configuration.

- **Verifying a chain needs no key.** Without `CANONICAL_DEPLOYER_PRIVATE_KEY`, `core`, `testing`,
  `test-token` and `private-test-token` check that every contract is already in place with a release's code, record it, and
  send nothing. A missing contract fails the run.
- **Chain Adoption** needs the class's Canonical Deployer. Each run prints, per contract, the
  Deterministic Address, the address it will use and the code there.
- **Mainnet deviations are gated.** On a mainnet, an override, another signing key or a contract
  recorded away from its deterministic address is a deviation. The wizard prints a warning that names
  each one and requires typing `deviate <profile>`. Non-interactive runs that sign, `core` included,
  refuse: nothing skips the typed confirmation. A run without a key only reports, and a deviation the
  record already lists as confirmed is reported but not confirmed again. `upgrade` refuses a key
  other than the mainnet Canonical Deployer. Testnet deviations are reported and recorded, not gated.
- **A deployer holds no role.** On a non-local chain the paymaster's `--role-admin` must be a timelock
  or Safe: the signing key and the Canonical Deployers are refused, and so is an existing paymaster on
  which one of them holds `ROLE_ADMIN`.
- **Overrides are verified, not trusted.** An overridden paymaster proxy must point at the planned
  implementation, so overriding the proxy usually means overriding `paymasterImplementation` too.
  The timelock is not an override key: its address is the profile's `timelock.address`. The
  `address-overrides.json` file sets only third-party addresses (the EntryPoint).
- **R-29** covers 8453, 84532 and 11155111, and every chain whose profile or record says `mainnet`.
- **Local chains** (31337/31338/31339) impersonate the local deployer with `--impersonate` and need no key.

```bash
pnpm deploy:cli addresses                                          # deterministic addresses per class
pnpm deploy:cli core --rpc <url> --role-admin <timelock>           # no key: verify only
pnpm deploy:cli core --rpc <url> --network testnet --role-admin <timelock>   # a chain without a profile
pnpm deploy:cli core --rpc <local url> --role-admin <0x…> --impersonate      # local chains
pnpm deploy:cli p256 --rpc <url>                                   # P-256 verifier, where RIP-7212 is missing
# With the class's Canonical Deployer in CANONICAL_DEPLOYER_PRIVATE_KEY (this shell only):
#   core --rpc <url> --chain <profile> --role-admin <timelock>     # a deviating mainnet: use deploy:guided
#   testing --rpc <url> --holder <0x…> --owner <0x…>               # never on an R-29 chain
#   test-token --rpc <url> --chain <profile> --holder <0x…>       # the test ERC-20 alone: served testnets
#                                                                  # too, never a mainnet; canonical deployer only
#   private-test-token --rpc <url> --chain <profile> --signed-rpc # the private test token alone: a Silent
#                                                                  # Data testnet whose profile opts in
#   upgrade --rpc <url> --contract paymaster --release v2
#   core --rpc <url> --chain <profile> --role-admin <timelock> --signed-rpc   # an RPC that rewrites `from`
```

`--signed-rpc` signs every request after the chain id read with the key the command sends from
(`deploy/signed-rpc.ts`): `CANONICAL_DEPLOYER_PRIVATE_KEY`, or `ROLE_ADMIN_PRIVATE_KEY` for `timelock` and
`handoff --execute`. `upgrade --execute` also signs the upgrader's own requests with
`UPGRADER_PRIVATE_KEY`. A Silent Data RPC keeps `from` only on a request that `from` signed, so
without the flag the CreateX simulation runs from a random address and role-gated estimates fail.
`provision:paymaster` takes the same flag. The flag without the key it needs is refused before any
request is sent (`provision:paymaster` reads the chain id first, to fall back to the anvil key on
31337). A `handoff` plan (no `--execute`) only reads, so it goes unsigned and needs no key. The
operator commands `pnpm contracts:deploy`, `contracts:provision`, `contracts:timelock` and
`contracts:handoff` take `--signed-rpc` too and pass it on.

`testing` deploys the test fixtures: `PrivateERC20` (`giano.test.erc20`) and `PermissivePaymaster`
(`giano.test.paymaster`). It refuses a production chain (R-29). It also deploys the private test token
`GianoTestPrivateErc20` (`giano.test.private-erc20`), a UCEF token whose balance only the holder can
read. Its `totalSupply()` stays public, so it shows the amounts minted (`fixtures/README.md`). It
builds on UCEF's `UCEFOwned`, from the `lib/ucef-contracts` git submodule.
The npm package leaves its source out: the source imports `lib/`, which the package does not ship,
and no consumer needs it. Its ABI is in `generated.ts`.

- On a remote chain, only when the chain's profile sets `"privateTestErc20": true`. Set it only where
  the RPC enforces private reads (Silent Data): on a public chain anyone can read the token's storage,
  so a "private" token would mislead. A production chain's profile (a mainnet, Base Sepolia or
  Sepolia) cannot set it.
- On a devnet, always.

`private-test-token` deploys that token alone, without `PrivateERC20` and `PermissivePaymaster`. Use it
on a remote Silent Data chain that the platform serves, where the permissive paymaster must not go. It
runs only where the chain's profile sets `"privateTestErc20": true`, never on a production chain, and on
a public chain only from the class's canonical deployer, so the token lands at its deterministic address
(`0xFA7B71b9A5397b8A4faCC9127BE1C665f2F2cA9b` on testnet). Add `--signed-rpc` on a Silent Data RPC.

No release carries the token: it exists only for the demo. The CLI deploys it from the committed
artifact `fixtures/private-test-erc20.json`, whatever the release (`fixtures/README.md`). Regenerate
the artifact with `pnpm gen:fixtures` after a change to the token or to UCEF; CI fails on drift. The
record names its release as `fixture`, with the artifact's fingerprint. The artifact keeps the
fingerprints of its earlier versions, so a chain that holds an earlier token still matches. The registry lists it as
`privateTestErc20`, and `gen:addresses` fails on a production chain that carries it.

The CLI takes a chain's class and overrides from `--chain <profile>`, else from the committed profile
with the chain's id, else from `--network mainnet|testnet` (no overrides). `core` deploys `--release`,
else the profile's `release`, else the latest; without a key it only verifies and accepts any
release's code, since a chain keeps the release it was adopted at. An existing paymaster must have the
planned implementation, ROLE_ADMIN and EntryPoint; fees that differ from the flags or profile are
reported, not refused, because the fee and parameter admins tune them.

`core` deploys the wallet implementation, the factory, the paymaster implementation and the
paymaster proxy. The proxy is a stock `ERC1967Proxy` with an empty payload that CreateX initialises
in the same transaction (`deployCreate3AndInit`), so no unconfigured proxy is ever exposed and
nothing operator-specific reaches its init code. Paymaster options: `--entry-point`,
`--default-fee-wei`, `--post-op-gas-allowance`, `--penalty-bps`.

`upgrade` deploys the release's implementation under its versioned label. For the paymaster it
then prints the `upgradeToAndCall` calldata for whoever holds `UPGRADER_ROLE` (a timelock in
production), or sends it with `--execute` from `UPGRADER_PRIVATE_KEY`. Upgrades go through UUPS: a
replacement proxy would strand its tenant balances and funding address. No initializer runs.

Every run writes `deployments/<chainId>.json`: the network class, the signer and, per contract, its
address, Deterministic Address (`expected`), whether it is deterministic, release, code hash, fingerprint and
transaction, plus every deviation. **Commit it** for every chain except the local ones;
`pnpm gen:addresses` builds `addresses.ts` from these records and fails if a recorded fingerprint
matches no release of that contract (for the private test token: its fixture artifact). Per-chain extras the CLI does not deploy (e.g. a non-default
EntryPoint) go in `address-overrides.json`.

The `giano-contracts-deployer` image (`Dockerfile.deployer`) runs `core` (and `testing` with
`DEPLOY_TESTING=true`) from environment variables, with `NETWORK` naming the chain's class, and
optionally `CHAIN_PROFILE_JSON` and `DEPLOYMENT_RECORD_JSON` (the chain's profile and committed record)
so a chain at non-deterministic addresses is verified where it is; see
`scripts/deployer-entrypoint.mjs`. On an RPC that refuses `eth_getStorageAt` (Silent Data),
`ACCEPT_UNVERIFIED_IMPLEMENTATION=true` passes `--accept-unverified-implementation` to `core`.
`SELF_HOSTED=true` passes `--self-hosted`: a self-hosted install's own key, in `CANONICAL_DEPLOYER_PRIVATE_KEY`, deploys
the contracts for the one chain it serves, at that key's own addresses, also on a mainnet
([the mainnet guard](../../deploy/contracts/README.md#the-mainnet-guard)). Without `CANONICAL_DEPLOYER_PRIVATE_KEY` it only verifies, which is how the
Helm pre-install Job runs in a client's cluster. Never give it a Canonical Deployer there.
The image's `giano-addresses.<chainId>.json` lists the private test token only on a chain that gets
it (a devnet, or a profile that opts in, with `DEPLOY_TESTING=true`).

### Local chains

```bash
pnpm local:node        # anvil
pnpm local:deploy      # CreateX, EntryPoint, P-256 verifier, every core contract and fixture
```

`local:deploy` impersonates the fixed local deployer, so it needs no key. It also deploys the private
test token `GianoTestPrivateErc20` from its fixture artifact on every run. On a devnet the CLI
also takes `--release dev` (the working tree, unreleased), `--impersonate`, `install-createx` and
`install-entrypoint`. The e2e devnet state is built the same way (`e2e/devnet/generate-state.mjs`).

## Sponsorship Signer verification and upgrades

Paymaster sponsorship authorisations support ECDSA signatures only; ERC-1271 contract signers
are not supported. Validation recovers the signing address and checks it against the signer
allowlist without inspecting or calling the signer. Safe-mode ERC-4337 bundlers reject
`EXTCODESIZE` against an account with no code. Invalid signatures, including estimation stubs,
return signature-validation failure.

## Reading a proxy's implementation

`erc1967.ts` reads which implementation an ERC-1967 proxy, such as the paymaster proxy, delegates
to. The deploy tooling, `giano-doctor`, wallet-api's chain check and the paymaster SDK all use it.

```ts
import { proxyImplementation } from '@appliedblockchain/giano-contracts';

// The implementation address, or null when the proxy has none.
const implementation = await proxyImplementation(publicClient, paymasterProxy);
```

- `proxyImplementation(client, proxy, options?)` reads the implementation slot
  (`IMPLEMENTATION_SLOT`) with `eth_getStorageAt`. When that read succeeds, it reads no logs.
- When the RPC refuses the method `eth_getStorageAt` (a Silent Data gateway does), it falls back to
  the proxy's latest `Upgraded` event (`UPGRADED_TOPIC`). ERC-1967 requires that event on every
  implementation change, so the newest one names the current implementation.
  `isMethodRefusedError(error)` decides what counts as a refusal: JSON-RPC code -32601, -32004 or
  4200, or a message such as "method not whitelisted" or "method … is not allowed".
- Any other storage-read error, such as a timeout or a rate limit, is raised unchanged, and no logs
  are read. When the fallback fails too, the error names both failures and carries the
  storage-read error as `cause`.
- The fallback walks back from the latest block, newest first, in spans of at most 9,000 blocks,
  counted inclusively (`UPGRADED_LOG_CHUNK`). Several public RPCs refuse exactly 10,000, and
  wallet-api's platform read relay may be set as low as 9,000 (`PLATFORM_RPC_MAX_LOG_BLOCKS`). It
  stops at the first span that holds an event.
- The walk is bounded. It stops at `options.fromBlock` (default 0), for example the proxy's
  deployment block. One read sends at most `options.maxChunks` requests (default
  `UPGRADED_LOG_MAX_CHUNKS`, 1,000, that is 9,000,000 blocks). `maxChunks` must be a non-negative
  safe integer; any other value throws before any request. When a read reaches the limit without
  an event, it throws `UpgradedLogWalkLimitError`, and the next read through the same client
  continues the search further back from where the last one stopped. When an `eth_getLogs` request
  fails (a timeout, a rate limit), the read throws that error, and the next read through the same
  client continues below the blocks that were answered. `isUpgradedLogWalkLimitError(error)` tells
  the two apart. When the search reaches `fromBlock` without an event, it returns null.
- The deploy CLI records the block of each contract it deploys (`blockNumber` in
  `deployments/<chainId>.json`), and the registry carries the paymaster proxy's as
  `sponsorshipPaymasterDeployBlock`. wallet-api's chain check, `giano-doctor`, the deploy tooling
  and the paymaster SDK's `fromRegistry` client start the walk there, for the registry's proxy only.
- The result is kept per client object, per proxy and per `fromBlock`, up to a checkpoint 64
  blocks behind the head. Each read searches the blocks after the checkpoint again, so a caller
  that reads on every block normally sends one `eth_getLogs` request each time. An upgrade newer
  than the checkpoint is returned but not kept, so a reorganisation cannot leave a removed upgrade
  behind. A head below the checkpoint starts the walk again. The head is read uncached
  (`cacheTime: 0`), and concurrent reads of the same proxy through the same client share one walk.
- The fallback needs `getBlockNumber` and `request` on the client. Without them, the call raises
  the original storage-read error.
- `proxyImplementationWithSource(client, proxy, options?)` returns
  `{ implementation, source }`, where `source` is `"slot"` or `"logs"`. A `"logs"` answer is not
  verified against the implementation slot: the code the proxy delegates to, such as an
  implementation an upgrade installs, can emit an `Upgraded` event that names another address.
  wallet-api's chain check, `giano-doctor` and the paymaster SDK's `getHealth` report such an
  answer as a warning. The deploy tooling refuses it unless the operator passes
  `--accept-unverified-implementation` ([runbook](../../deploy/contracts/README.md)).
- `implementationFromUpgradedLogs(getLogs, latest, options?)` is the log walk alone, without the
  per-client memory, for a caller with its own log reader. `implementationFromSlot(word)` decodes a
  raw slot word.

The first walk costs one `eth_getLogs` request per 9,000 blocks since the last upgrade, at most
`maxChunks`. Each later read on the same client costs one request.

## Toolchain

Foundry is the only Solidity toolchain. `foundry.toml` pins everything that reaches the bytecode:
solc `0.8.28`, EVM `cancun` (EntryPoint v0.9 requires MCOPY and transient storage; deploy only on
chains implementing Cancun opcodes), optimizer runs `200`, `viaIR`, and the remappings in `remappings.txt`
(auto-detection is off: solc records remappings in the metadata hash).

Generated, committed files, so a fresh clone builds the TypeScript surface with no solc, no
submodules and no network:

| File | Source | Regenerate |
| --- | --- | --- |
| `generated.ts` | wagmi's `foundry` plugin over a build of `src/` | `pnpm gen:abis` |
| `release-fingerprints.ts` | `releases/<vN>/standard-input.json`, compiled with plain solc | `pnpm gen:releases` |
| `addresses.ts` | `deployments/<chainId>.json` + `address-overrides.json` | `pnpm gen:addresses` |
| `fixtures/private-test-erc20.json` | the same build of `src/` (the private test token) | `pnpm gen:fixtures` |

CI regenerates all four and fails on drift.

```bash
pnpm build:ts    # tsdown only — what prepublishOnly runs; needs no solc
pnpm build       # gen:abis + gen:addresses + tsdown (needs forge and the submodules)
pnpm test        # forge test (needs the submodules: pnpm git:init at the repo root)
pnpm storage:check
```

## Guided contract deployment

Run `pnpm contracts:deploy` from the repository root. Public chain configuration persists in
`deploy/chains/*.json`; use `--chain <profile>` or `--chain-config <file>` to choose a deployment.
The same profile drives `contracts:funding`, `contracts:provision`, `contracts:sponsorship` and
`contracts:doctor`. See [the deployment and address-cutover runbook](../../deploy/contracts/README.md)
for prerequisites, saved operator choices, read-only plans, provisioning, verification and recovery.
