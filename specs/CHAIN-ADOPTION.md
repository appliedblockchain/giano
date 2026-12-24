# Chain adoption checklist

Chains are adopted on client demand rather than from a fixed list, so adoption is a routine
operation and must be turnkey rather than tribal knowledge. This checklist is the deliverable
MC-146 requires, and **passing it is a gate, not an advisory** (MC-147): a chain that has not
passed it must not be added to any deployment's served list.

The property everything rests on: for a given passkey, the smart account address is identical on
every chain a deployment serves (MC-16). That holds only when every served chain's factory derives
the same wallets, which is true when each chain's factory and implementation sit at their class's
**deterministic addresses** **and run release code** there. The addresses are per chain, from the
registry (`getGianoDeployment(chainId)` in `@appliedblockchain/giano-contracts`); the code is
checked by **release fingerprint** (`releaseOf`, the runtime code hash with immutables masked),
wherever it sits.

Deterministic addresses are CREATE3 through CreateX: a function of the network class's canonical
deployer EOA and a fixed label only (`packages/contracts/README.md`). There is one canonical
deployer per class, `mainnet` and `testnet` (`DEPLOYERS` in `deploy/config.ts`), so every chain of
a class shares one set of addresses and testnet and mainnet addresses differ. The salts are
permissioned, so **only the class's canonical deployer can adopt a chain at the deterministic
addresses** — step 4 needs its key. Any other placement (an override, another signing key) is a
deviation: recorded always, and on a mainnet only with an explicit confirmation. Because an
address does not commit to bytecode, code is checked separately (steps 5 and 8).

EntryPoint v0.9 requires Cancun EVM opcodes (including `MCOPY`, `TLOAD`, and `TSTORE`) and
an EIP-1559 `basefee`. Confirm RPC support for `eth_call` state overrides and gas estimation.
See [E1 upgrade implications and chain evidence](../docs/ENTRYPOINT-V09-UPGRADE.md).

**The chain must have a native currency.** It may charge nothing for gas (a gas price of 0), but
some account must hold the native currency and be able to send it. Giano needs it for two things:

- **CreateX and the Arachnid factory, where absent:** their keyless presigned transactions have a
  fixed gas price of 100 gwei, whatever the chain charges, so their senders need 0.3 ETH and
  0.01 ETH (step 1).
- **`msg.value`:** the paymaster's stake and deposit, and the tenants' balances, are sent as value
  (step 7).

A chain whose genesis prefunds no account and that has no block reward or bridge has no native
currency, so it cannot be adopted.

**An RPC that restricts reads** (a Silent Data gateway, for example) needs three settings, and
no code change:

- **No `eth_call` state overrides:** set `bundler.stateOverride: false` in the chain's
  `GIANO_CHAINS` entry. The bundler then returns fixed gas limits instead of simulating
  (`services/bundler/README.md`). On a gas-charging chain, size the caps and balances for them
  (step 7).
- **No `eth_getStorageAt`:** nothing to set. wallet-api, giano-doctor and the paymaster SDK read
  the proxy implementation from its `Upgraded` logs when the RPC refuses the storage read, in spans
  of at most 9,000 blocks. That answer is not verified, so they report it as a warning. Once the
  paymaster proxy exists, the deploy tooling refuses it unless you pass
  `--accept-unverified-implementation`.
- **`from` rewritten on unsigned calls:** pass `--signed-rpc` to `pnpm contracts:deploy`
  (step 4), `pnpm contracts:provision` (step 7) and `pnpm contracts:timelock` and
  `pnpm contracts:handoff` (step 7a). Each request is then signed with the key the command sends
  from, so the RPC keeps the operator as `from`: `CANONICAL_DEPLOYER_PRIVATE_KEY` for step 4,
  `ROLE_ADMIN_PRIVATE_KEY` for steps 7 and 7a. Each command refuses to
  start without its key. The low-level `deploy:cli` and `provision:paymaster` take the same flag. A
  later `deploy:cli upgrade --execute --signed-rpc` signs with `CANONICAL_DEPLOYER_PRIVATE_KEY`, and the
  upgrader's own requests with `UPGRADER_PRIVATE_KEY`. Without the flag, role-gated calls fail
  with `AccessControlUnauthorizedAccount`, and the CreateX simulation runs from a random address.
  A command that sends no transaction (a `--plan`, `contracts:doctor`) needs no signature.

## The checklist

```
1.  CreateX present at 0xba5Ed099633D3B313e4D5F7bdc1305d3c28ba5Ed?
      Every canonical contract is deployed through it (MC-25). Most EVM chains have it; where
      absent, deploy it with its own keyless presigned transaction (github.com/pcaversaccio/
      createx) — that is what puts it at the same address everywhere. The deploy CLI refuses
      to run without it.

2.  EntryPoint v0.9 at 0x433709009B8330FDa32311DF1C2AFA402eD8D009?
      The account implementation HARDCODES this address, so against a different EntryPoint
      the implementation is different code: it would still land at the deterministic address, but
      as code that matches no release fingerprint (MC-141). Verify runtime code with giano-doctor, including its chain-dependent EIP-712 cache. A PRIVATE
      chain will not — deploy it there BEFORE any Giano contract (`deploy:cli
      install-entrypoint` is the local recipe).

3.  RIP-7212 P-256 precompile present?
      Informational; drives fee tuning. Where absent, the wallet verifies passkeys with the
      FreshCryptoLib built into its own code, at a higher gas cost, and giano-doctor reports it
      as information, not a failure. Deploying the shared FreshCryptoLib verifier
      (`deploy:cli p256 --rpc <url>`) is an optional optimisation; it sends a pre-EIP-155
      transaction, so check that the RPC accepts one before funding it.

4.  Rehearse, then deploy the contracts with the guided wizard and the Canonical Deployer of
      the chain's Network Class (the profile's "network"). First run the whole path on a fork, with a
      throwaway stand-in deployer, nothing sent to the chain (deploy/contracts/README.md,
      "Rehearsal"):
        pnpm contracts:rehearse --chain <profile> --platform
      Both canonical keys are development-team keys kept in 1Password, outside ABIP-8 scope
      (docs/key-ceremony.md names the items). Load the key for the class from its 1Password item
      into the deploying shell's environment only (CANONICAL_DEPLOYER_PRIVATE_KEY) — never into a
      file in the repository, a dotenv or a client's configuration; a testnet adoption uses the
      testnet key, never the mainnet one:
        pnpm contracts:deploy --chain <profile> --role-admin <Bootstrap Key address>
      The paymaster's ROLE_ADMIN starts on the Bootstrap Key, which provisions it (step 7)
      and then hands the timelocked roles to the timelock (step 7a). It must not be a key that deploys
      (the signer or a Canonical Deployer). On a mainnet profile any deviation (an override, another
      signing key, a contract recorded away from its deterministic address) needs `deviate
      <profile>` typed in the wizard. The low-level `deploy:cli core` runs the same chain
      prerequisite checks (CreateX codehash, EntryPoint v0.9, Cancun) but has no prompt, so it
      refuses every mainnet deviation.
      Where the RPC rewrites `from` on unsigned calls (see above), add --signed-rpc. The wizard then
      signs every request with CANONICAL_DEPLOYER_PRIVATE_KEY, and refuses to start without it:
        pnpm contracts:deploy --chain <profile> --role-admin <Bootstrap Key address> --signed-rpc
      Anyone can verify the deployment afterwards WITHOUT a key. The check only reads, so it needs
      no --signed-rpc; it verifies every contract and its code and sends nothing:
        pnpm --filter @appliedblockchain/giano-contracts \
          deploy:cli core --rpc <url> --chain <profile> --role-admin <Bootstrap Key address>
      From a committed release, never a fresh build (MC-26): the release's creation code is
      what every chain gets. Idempotent; commit the record it writes
      (packages/contracts/deployments/<chainId>.json).

5.  Assert the code is release code.
      pnpm --filter @appliedblockchain/giano-contracts gen:addresses fails on a recorded code
      fingerprint that matches no release of that contract (MC-99). Code that is no release's
      means the wrong EntryPoint or a contract that did not come from a release — do NOT
      register the chain; find the cause (step 2 is the usual culprit). Review every deviation
      the record lists.
      A match does not prove the EntryPoint: an older release (EntryPoint v0.7) also has a
      committed fingerprint. Step 8 checks that implementation.entryPoint() is the configured
      EntryPoint.

6.  Fund the bundler's executor account on this chain.
      Each chain needs the submission account funded on it (MC-98); the executor fronts gas
      for every bundle. One key serves every chain (nonces are per chain), so this is the
      same address funded once more, not a new key.

7.  Stake and fund the paymaster; register tenants and the role holders on this chain.
      The proxy comes with step 4; then pnpm contracts:provision, with the sponsorship signer's
      ADDRESS and one ROLE_HOLDER_* per immediate role (PAYMASTER_GRANT_ALL_TO, every role on one
      address, is a testnet shortcut a mainnet refuses; a mainnet needs all six, each a different
      address). Sponsorship is per chain: every tenant
      that sponsors here funds a balance HERE, and configures its rules HERE — nothing is
      inherited from another chain (MC-67).
      Where the RPC rewrites `from` on unsigned calls, add --signed-rpc: provisioning then signs
      every request with ROLE_ADMIN_PRIVATE_KEY.
      On a gas-charging chain with bundler.stateOverride: false, every operation carries the
      bundler's fixed limits: verification 1,000,000, call 300,000 (unless the wallet sends its
      own), paymaster verification 200,000 and post-op 100,000. Giano's wallet sends 800,000
      verification and wallet-api's stub 150,000 paymaster verification, so these are the maxima. The maximum charge is then about
      1.6 million gas plus pre-verification gas, times maxFeePerGas, about four times that of a
      simulated ETH transfer. Settlement still charges the actual cost. Size for that maximum:
        - the paymaster deposit: it must cover the prefund of every operation in flight;
        - each tenant's balance on this chain: wallet-api reserves the maximum charge before
          it signs;
        - each tenant's maxCostPerTxWei rule, and the platform's wallet-management cap
          (SPONSORSHIP_WALLET_MANAGEMENT_CAP_WEI): a cap below the maximum charge refuses the
          operation.
      A gasless chain needs none of this: the gas part of the charge is 0. Gasless means a gas
      price of 0 and, on an OP Stack chain, an L1 fee of 0 (`chargesNoGas`).

7a. Hand the timelocked roles to the timelock (G9; docs/PAYMASTER-TIMELOCK-RUNBOOK.md §2).
      pnpm contracts:timelock, then pnpm contracts:handoff. The hand-off first checks the timelock
      against the profile (release code, proposers, executors, delays; on a mainnet, proposers
      that are contracts, not keys or EIP-7702-delegated EOAs) and refuses on any difference,
      because it renounces the operator's ROLE_ADMIN and cannot be undone. From then on
      contracts:provision refuses (ROLE_ADMIN is the timelock's); role changes are timelock
      proposals.
      Where the RPC rewrites `from` on unsigned calls, add --signed-rpc to both. They then sign every
      request with the ROLE_ADMIN key (ROLE_ADMIN_PRIVATE_KEY), and refuse
      to start without it. Where ROLE_ADMIN is a Safe, plan the hand-off without --execute and send
      the Safe batch it writes. The plan only reads, so it needs no key and no --signed-rpc:
        pnpm --filter @appliedblockchain/giano-contracts deploy:cli handoff --rpc <url> \
          --chain <profile> --timelock <0x…> --role-admin <Safe> --safe-json <file>

8.  giano-doctor chain --rpc <url> --chain <profile> …  → must be green.
      The same checks the wallet-api runs at boot: endpoint identity, EntryPoint, factory +
      implementation (release code, the factory clones the chain's implementation, and
      implementation.entryPoint() is the configured EntryPoint), P-256,
      paymaster stake/deposit (MC-100). It also reports whether each address is deterministic
      for the class; with the profile (--chain, or --chain-config <file>) it takes the chain id
      from it and fails on an undeclared mainnet deviation.

9.  Add the entry to GIANO_CHAINS; roll the deployment.
      The backend chain document (packages/contracts/chains.ts) is shared by wallet-api, the
      bundler and paymaster-admin, so one entry adds the chain to all three: the running
      giano-bundler serves it at POST /<chainId>, and wallet-api derives that URL from
      BUNDLER_BASE_URL — no new bundler service.
      Chain Adoption is a DEPLOYMENT action, never an admin API call (MC-91). The
      wallet-api re-verifies every configured chain at boot and refuses to start on any
      structural failure (MC-20, MC-49); a merely unreachable chain starts 'unavailable'
      and is retried (MC-54).
      Relay policy: wallet-api seeds the chain's row in chain_relay_policy at start
      (allowedPaymasters = the chain's sponsorshipPaymaster). Fee caps are seeded only for
      chains in KNOWN_CHAIN_FEE_CAPS (services/wallet-api/src/services/chain-fee-caps.ts:
      1, 11155111, 10, 8453, 84532). On a production deployment, for any other chain set
      maxFeePerGas / maxPriorityFeePerGas in the console's Relay policy tab, or every
      operation on it is refused under 'chain-policy'.

10. Verify end to end.
      GET /v1/version lists the chain as ready; a sponsored transaction succeeds on it.
```

Steps 2 and 5 are the ones that fail *silently* if skipped — a deployment against a
non-canonical EntryPoint produces perfectly working contracts at the deterministic addresses,
running an implementation bound to an EntryPoint the bundlers do not use. The address checks all
pass; only the code checks catch it: step 5 (`code-not-release` at wallet-api boot) when the code is
no release's, and step 8's `implementation.entryPoint()` check (`implementation-entrypoint-mismatch`
at boot) when it is an older release built for EntryPoint v0.7.

## The one-chain (self-hosted) profile

A Self-Hosted Deployment with one chain configures a `GIANO_CHAINS` list of one entry (`chainId`,
`name`, `rpcUrl`, and `walletApi.bundlerUrl` or `BUNDLER_BASE_URL`), and the same one-entry lists
for wallet-web (`GIANO_CHAINS`) and the console (`GIANO_DEPLOYMENTS`). The scalar shorthand
(`CHAIN_ID`, `RPC_URL`, `BUNDLER_URL`, wallet-web's `GIANO_CHAIN_ID`, the Helm scalars) was removed
in 10.0.0: every component refuses to start while one of those variables is set, naming the field
that replaces it. It never sees a chain picker. One chain is the degenerate case of N, not a
separate build or mode (MC-86, MC-87).

The things it **does** need, and which are easy to miss: **EntryPoint v0.9 and CreateX at their
canonical addresses** (steps 1 and 2). A private chain will have neither; without EntryPoint the
implementation is not release code, and without CreateX nothing can be deployed at all.

## Per-chain operating costs (recurring)

Serving a chain costs, per chain and forever (MC-75, MC-98):

- the bundler executor account funded on that chain, monitored
  (`giano_bundler_executor_balance_wei`, labelled by chain);
- a staked, funded paymaster deposit, monitored (low-balance alerting);
- an RPC endpoint, and the bundler's path for that chain, monitored (`giano_chain_available`,
  `giano_bundler_chain_ready`, per-chain watcher lag metrics);
- for every sponsoring tenant, a funded per-chain balance — tenants fund per chain, and
  balances never pool across chains (D7).
