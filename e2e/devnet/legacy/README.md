# First-generation Giano on a local chain

The contracts a local stack needs to reproduce a **first-generation Giano wallet**, one that runs on EntryPoint v0.7 and accepts presence-only passkey signatures, and its in-place upgrade to Next Gen. The e2e stack's `legacy` profile deploys them on Devnet A, and the reference app in `demos/legacy-migration` uses them.

| Contract | What it is |
| --- | --- |
| `LegacyGianoSmartWallet` | Giano's own `GianoSmartWallet` (`packages/contracts/src`) with two overrides: `entryPoint()` returns EntryPoint v0.7, and passkey signatures do not need the user-verification flag. It adds no storage, so an owner can `upgradeToAndCall` it to the Next Gen implementation and keep its owners. |
| `GianoSmartWalletFactory` | Giano's own factory, constructed with the first-generation implementation. |
| EntryPoint v0.7 | The public release (`@account-abstraction/contracts@0.7.0`), at its canonical address `0x0000000071727De22E5E9d8BAf0edAc6f37da032`. `vendor/entrypoint-v0.7.json` holds its init code and where it came from. |
| `Escrow`, `EscrowFactory` | The reference app's escrow: a payer funds it, then releases it to a fixed receiver. Only the app's operator (anvil account 6) opens escrows. |
| `DemoDollar` | A 6-decimal ERC-20 anyone can mint. |

The escrow, the factory and the demo dollar are written for this repository, to give the reference app something whose payer and receiver must survive the migration.

## Files

- `src/`, `test/`: a Foundry project. The wallet and factory are imported from `packages/contracts`, with the same compiler settings.
- `build.mjs`: builds, then writes `contracts.json` with each contract's ABI, init code, CREATE2 salt and address.
- `contracts.json`: the build output. It is committed, so nothing else needs Foundry.
- `deploy.mjs`: deploys `contracts.json` through the deterministic-deployment proxy. It uses no dependencies and is idempotent, and it fails if a contract lands anywhere but its committed address.

## Commands

```sh
# Rebuild after a change here or to packages/contracts' wallet (needs forge), and commit the result
node e2e/devnet/legacy/build.mjs

# Run the test: a first-generation account upgraded in place keeps its address and owners
(cd e2e/devnet/legacy && forge test)

# Deploy on a running local anvil (the e2e stack's `legacy` profile does this for you)
RPC_URL=http://127.0.0.1:8545 node e2e/devnet/legacy/deploy.mjs
```

Never deploy `LegacyGianoSmartWallet` as a new wallet: it exists to reproduce accounts that already exist.
