# Design

## Context

Silent Data runs a node per environment inside a GCP TDX confidential VM. The VM's image is measured, and its keys are created inside it on first start, kept on its state volume and backed up encrypted. Giano joins that image as a self-hosted install (`reference`): wallet-api, the bundler, wallet-web and paymaster-admin in the same VM, its own Postgres database, and its own contracts, deployed by the VM on first start.

The VM reaches the chain two ways:

- the node (op-reth) directly. It answers every method, with no privacy filter;
- Silent Data's public RPC (custom-rpc). Without a token it allows only reads, and it redacts what an unsigned reader may not see: calldata, sender, gas, private events.

## Goals / Non-Goals

**Goals:** a self-hosted install that runs unattended in a TEE, serves one chain, and owns its keys, console and contracts. No change for any deployment that does not set the new values.

**Non-Goals:** an HSM adapter; attestation endpoints; Silent Data's own image, which lives in Silent Data's repository.

## Decisions

### D1. `GIANO_KEY_CUSTODY=tee`, not a new signer kind

A new value next to `SPONSORSHIP_SIGNER_KIND` states where the process runs. The signer stays `local`: the signing code does not change, only the production check. A new signer kind would duplicate the local signer for no gain.

- wallet-api does not create the key. The operator creates it inside the TEE and passes it to wallet-api there. The value is a claim only the TEE's operator can make true, and the docs say so.
- Only `reference` accepts it. Giano's own environments refuse it, so one variable cannot switch off their production rule.

### D2. `reference` reads its console from two variables

`GIANO_CONSOLE_DOMAIN` becomes `siweDomain`, and `siweUri` is `https://<domain>`. `GIANO_BOOTSTRAP_ADMINS` is a comma-separated list of addresses. Each admin gets the id `admin-<address without 0x, lowercase>`, which the platform admin table accepts and which cannot collide.

- Only `reference` reads them. Every other environment refuses them, so Giano's own environments stay "a reviewed change in code".
- Admins without a domain are refused: they could never sign in.
- The domain must be a lowercase hostname. A scheme, port or path would make every sign-in message wrong.
- `resolveEnvironment` validates both, and both callers use it (`config.ts`, `init.ts`), so the two cannot disagree.
- The init step still writes the admins only into an empty table.

In a TEE these values sit in the measured configuration, so they keep the "reviewed change" property.

### D3. `bundler.lookupRpcUrl`

The two lookup methods answer anyone, through wallet-api's relay. They get their own RPC. Unset, they read where they read today, so nothing changes for other installs. The registry reuses the submission client when both URLs are the same. Otherwise it checks the lookup RPC's chain ID before the chain goes ready, as it does for the submission RPC. A lookup RPC on another chain would answer null for every operation, without an error.

### D4. `core --self-hosted`

The flag makes the signing key the chain's canonical deployer for the run, as the rehearsal stand-in does (`activateSelfHosted` next to `activateRehearsal`). The key's own CREATE3 addresses are then the expected ones. So:

- the "mainnet canonical deployer is not configured" blocker does not apply;
- the key's contracts are not deviations, and the wizard is not needed;
- an override, or a contract recorded elsewhere, is still a deviation, and a mainnet still refuses it;
- the role admin can never be that key (`isClassDeployer` knows it).

It is refused with a Giano canonical deployer, on a local chain, during a rehearsal, without a key, and for any command but `core`. `timelock` and `handoff` need no flag: they take the paymaster from the deployment record (`paymasterProxy`), which works whoever deployed it.

Giano's fixed addresses exist so one wallet has one address on every chain. A single-chain install has no use for that (BR-25: its wallets are a universe of their own).

## Privacy review (plan step 3)

What reaches a user, per bundler method, when submission reads the node and the lookups read the public RPC:

- **`eth_getUserOperationReceipt`** works through the public RPC. The receipt carries the bundle transaction's public logs only. `from`, `to` and `gasUsed` come back redacted; the outcome comes from the `UserOperationEvent` (`restricted-chain-support`). Nothing more than the public RPC shows.
- **`eth_getUserOperationByHash`** answers `null`: the public RPC returns the bundle transaction with calldata `0x`, and the bundler never rebuilds the operation. wallet-web and the SDK never call it, and wallet-api's status check already falls back to the receipt (`services/wallet-api/src/routes/userops.ts`). The relay keeps the method.
- **`eth_sendUserOperation`** simulates against the node with the real EntryPoint. A bad signature fails validation before any call runs, so only the account's owner learns anything.
- **`eth_estimateUserOperationGas` does not leak through wallet-api.** With `stateOverride: true`, the estimate runs `EntryPointSimulations` against the node. Giano's account returns "signature failed" instead of reverting, by design (`GianoSmartWallet.sol`, `validateUserOp`), so the simulation goes on and runs the call as that account. A caller who reaches the bundler directly could ask what any call would do from any Giano account. Through wallet-api's relay that is not possible: the relay accepts an estimate only for the session's own wallet, and refuses a caller's state override (`services/wallet-api/src/routes/bundler-relay.ts`). So the install keeps `stateOverride: true` and real estimates, and its bundler must not be reachable except through wallet-api (bound to the loopback address, for example). `stateOverride: false` is for an RPC that refuses state overrides, such as Silent Data's public RPC; the node accepts them.
- **Logs can carry calldata.** Several error logs write the raw error (`err: error`): in the bundler, "request failed", "could not re-price the stuck transaction" and "lost track of a submitted user operation"; in wallet-api, the relays and the paymaster watcher. A viem error's message includes the call's arguments and the HTTP request body, so it can hold calldata or a signed transaction. Logs leave the VM. **Decision:** a log serializer that keeps only a viem error's `shortMessage`, in both services. A separate pull request, stacked on this one, adds it.

## Risks / Trade-offs

- `GIANO_KEY_CUSTODY=tee` set on an ordinary host gives the key no protection → the docs say so in every place the value appears, and the value is never a default.
- A bundler reachable from outside the VM would let anyone simulate any Giano account against the node → the install binds it to the loopback address; only wallet-api reaches it.
- `--self-hosted` with a mistaken key deploys at that key's addresses → the key is refused if it is a canonical deployer; a wrong operator key only affects the operator's own chain.

## Migration Plan

Additive. A deployment that sets none of the new values behaves as before. Release `@appliedblockchain/giano-contracts` with a minor changeset.
