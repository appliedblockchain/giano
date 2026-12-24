# Production keys and the key ceremony (ABIP-8)

Every private key that can move mainnet value or hold a privileged role in a live Giano deployment
is produced by the [ABIP-8 Key Generation Ceremony](https://app.notion.com/p/applied-blockchain/ABIP-8-Key-Generation-Ceremony-399b61bd7d52811b8811f762cbe1bde0).
The ceremony is run by **DevOps only**: the development team never has access to these keys, and
neither do clients. The canonical deployer keys are the exception. They only pay deployment gas and
hold no authority, so the development team creates them and keeps them in 1Password
([below](#canonical-deployers)). The service keys of a self-hosted TEE install are the other exception:
the operator creates them inside the TEE, with no ceremony
([below](#keys-of-a-self-hosted-tee-install)). This page is the Giano-specific part: which keys exist, where each one lives,
and what to do with it. For how a ceremony itself is run (the clean VM, `multichain-keygen --rng
openssl`, quiet mode, the Notion record template), read ABIP-8. This page does not restate it.

The repository-level contract is the `production-key-ceremony` capability in OpenSpec.

## Inventory

A key is **in scope** if it can move mainnet value, sign production transactions, or hold a
privileged role on a deployed contract or service. If the classification is unclear, treat it as in
scope. Whoever adds a key to a service or tool adds it here in the same PR.

| Key | What it signs, or the role it holds | ABIP-8 scope | Where it lives | Consumed by |
|-----|-------------------------------------|--------------|----------------|-------------|
| **Canonical deployers**, one for **mainnet** and one for **testnet** (`DEPLOYER_PRIVATE_KEY` / `CANONICAL_DEPLOYER_PRIVATE_KEY` for the deploy tooling) | Own the canonical CREATE3 salts of their network class, so they decide *where* Giano's contracts land on a chain of that class. They pay the deployment gas and nothing else: no role, no funds and no authority on any deployed contract (`ROLE_ADMIN` is a separate key). | **Out of scope.** They are not hot keys: they are never deployed to a live environment and are used only from the deploying shell, for each chain adoption and for every upgrade target of their class (a mainnet upgrade target must come from the mainnet deployer). They hold only a gas float. A leak is still serious: see [Loss or leak](#canonical-deployers). | 1Password, provided by the development team. Two independent keys, never one key or two derived from a common seed. | the deploy tooling, run by the development team. Never a service, never a client deployment. The Helm deployer Job runs **without** them and only verifies. |
| **Sponsorship signer** (the key stored in paymaster-admin's *Sponsorship signer* tab; before the first switch, `SPONSORSHIP_SIGNER_KEY_REF`) | Signs paymaster sponsorship data, i.e. authorises spending the operator's gas. Holds no funds. | Production: in scope, but a self-hosted TEE install creates it [inside the TEE](#keys-of-a-self-hosted-tee-install), with no ceremony. Testnet `dev` and `stg`: out of scope. | Hosted Deployment: a KMS key from the workspace's pool, generated inside KMS by the Terraform ([form 2](#form-2-a-key-generated-inside-kms)) and never exported. Before a workspace's first switch, it signs with a local key in Secrets Manager. Each workspace's store: [below](#sponsorship-signer-by-workspace). Self-hosted, outside a TEE: inside AWS KMS (a key ARN in `SPONSORSHIP_SIGNER_KEY_REF`), or a local key, which wallet-api refuses in the `production` class. Self-hosted TEE install (`GIANO_KEY_CUSTODY=tee`): a local key inside the TEE only. wallet-api refuses to start with a KMS key there. | wallet-api |
| **Bundler executor** (`BUNDLER_EXECUTOR_PRIVATE_KEYS`) | Submits and **pays gas for** every `handleOps` transaction; funded on each chain. | Production: in scope, but a self-hosted TEE install creates it [inside the TEE](#keys-of-a-self-hosted-tee-install), with no ceremony. `dev` (Base Sepolia, Ethereum Sepolia): out of scope. | Hosted Deployment: 1Password `secrets-<env>` field `alto-executor-key` (Alto-era name), mirrored to Secrets Manager; `prd` uses the `Giano prd` vault. Self-hosted TEE install: inside the TEE | giano-bundler |
| **Paymaster `ROLE_ADMIN`**, and the TimelockController's **proposer/executor** keys | Grants every other paymaster role (`SIGNER_ADMIN`, `FEE_ADMIN`, `FEE_COLLECTOR`, `STAKE_ADMIN`, `TENANT_ADMIN`, `PARAM_ADMIN`, `PAUSER`, `UPGRADER`). In production it is a TimelockController, whose proposer and executor keys are the real signers. | Production: in scope (every key that can propose or execute). `dev`: a developer-held EOA on testnets, out of scope. | Production: DevOps secret store, one ceremony per key. Testnets: one EOA, 1Password item "Giano testnet admin" (`0x033178C012FAAB6977FE3b760e5Ca9BBAb4F3030`): the bootstrap `ROLE_ADMIN` (profile `roleAdmin`) and the timelock's proposer and canceller | the timelock; `provision:paymaster` and `upgrade --execute` (`UPGRADER_PRIVATE_KEY`) only on a devnet or a first-run testnet |
| **Immediate paymaster role holders** (`ROLE_HOLDER_SIGNER_ADMIN`, `ROLE_HOLDER_PARAM_ADMIN`, `ROLE_HOLDER_PAUSER`, `ROLE_HOLDER_STAKE_ADMIN`, `ROLE_HOLDER_TENANT_ADMIN`, `ROLE_HOLDER_FEE_COLLECTOR` name their addresses for `contracts:provision`) | One role each, sent directly rather than through the timelock: signer admin, parameter admin, pauser, stake admin, tenant admin, fee collector ([runbook §1](PAYMASTER-TIMELOCK-RUNBOOK.md#1-the-topology)). A leak is bounded to its role (runbook §5). | Production: in scope, one key or Safe per role. Testnet `dev`: out of scope (developer-held, or `PAYMASTER_GRANT_ALL_TO` on a testnet). | Production: DevOps secret store, or a Safe. Testnets: all six on the testnet admin key (`PAYMASTER_GRANT_ALL_TO`, item "Giano testnet admin") | the paymaster-admin and the giano-paymaster CLI |
| **Paymaster operator** (`DEPLOYER_PRIVATE_KEY` in `provision:paymaster` and the paymaster-sdk CLI) | Stakes the paymaster and funds tenants' sponsorship balances. The same variable name as the canonical deployer's, but a different account. | Production: in scope (moves mainnet value). Testnets and devnets: out of scope. | Production: DevOps secret store. Testnets: the testnet admin key, 1Password item "Giano testnet admin" (it is the profiles' `roleAdmin`, so it provisions) | `provision:paymaster`, the paymaster-sdk CLI |
| Anvil dev keys ([`E2E-DEV-KEYS.md`](E2E-DEV-KEYS.md)) | Local chains 31337/31338/31339 and CI only; recoverable from anvil's public mnemonic. | Out of scope: local and CI keys. They must never be used on a public chain. | committed / anvil defaults | e2e, devnet |

Giano has no production environment yet (`infra/versions.json` `prd` is empty), and the mainnet
canonical deployer is not configured yet (`DEPLOYERS.mainnet` is `null` in
`packages/contracts/deploy/config.ts`; the testnet one is set). No in-scope key exists today. Every
key in scope above is created by a ceremony when it is first needed, except the keys that the next
section covers.

### Keys of a self-hosted TEE install

This rule is for a self-hosted install that runs inside a measured trusted execution environment, with
`GIANO_KEY_CUSTODY=tee` (`GIANO_ENVIRONMENT=reference` only). **The operator creates each service key
inside the TEE, and the key never leaves the TEE unencrypted.** A service key is a key that a running
service of the install signs with. The TEE is the only place to create and use such a key.

These keys need no ABIP-8 ceremony and no ceremony record, in the `production` class too. The operator
creates each key inside the TEE and passes it to its service there. Do not use form 1 or form 2 for it.

| Key | Covered by the rule | Who enforces it |
|-----|---------------------|-----------------|
| Sponsorship signer (`SPONSORSHIP_SIGNER_KEY_REF`) | Yes | wallet-api refuses to start with a KMS key. The operator creates the local key inside the TEE. |
| Bundler executors (`BUNDLER_EXECUTOR_PRIVATE_KEYS`) | Yes | The operator. |
| The install's own deployer key (`SELF_HOSTED=true`), when the install creates it inside the TEE | Yes | The operator. No running service reads it. |
| Canonical deployers | No | Applied Blockchain holds them, and never gives them to a client. |
| Bootstrap Key, and any other holder of `ROLE_ADMIN` | No | It holds authority over the contracts, and stays with its holder outside the TEE. |
| Timelock proposer and executor keys | No | They are the real signers of the role admin in production, and stay with their holders outside the TEE. |
| Immediate role holders: signer admin, parameter admin, pauser, stake admin, tenant admin, fee collector | No | Each holds authority over the contracts, and stays with its holder outside the TEE. |
| Paymaster operator | No | No running service signs with it. It stays outside the TEE. |
| Platform admins' keys | No | Each admin holds a wallet. |

A key that the rule does not cover follows the same rules as outside a TEE. An in-scope production key,
for example the paymaster operator's, still comes from a ceremony.

**What wallet-api enforces.** With sponsorship enabled, wallet-api refuses to start with a KMS key, in
every deployment class. It also refuses to check a key or switch the signer in paymaster-admin. It
enforces nothing else. It cannot check that it runs in a TEE, or where a local key was created. The
operator is responsible for the rest of the rule. On an ordinary host, `GIANO_KEY_CUSTODY=tee` gives a
key no protection, so never set it there.

To replace the sponsorship signer of a TEE install, follow "Rotate the signing key", "In a TEE", in
[`specs/DEVELOPER-GUIDE.md`](../specs/DEVELOPER-GUIDE.md).

### Sponsorship signer by workspace

Every `infra/iac` workspace signs with a local key today. The Terraform also creates a pool of KMS
keys in each workspace, `var.sponsorship_signer_keys` (2 by default), which a platform admin can
switch to. The *Sponsorship signer* tab of the workspace's paymaster-admin shows the active key: its
kind, key ARN and address. Only that tab says which key signs, because a switch changes neither the
environment nor an alias. To switch, follow the [rotation runbook](SPONSORSHIP-SIGNER-RUNBOOK.md).

| Workspace | Store in use today (the local key, until the first switch) | KMS keys it can switch to | Where to read the active key |
|-----------|-------------------------------------------------------------|---------------------------|------------------------------|
| `dev` | Secrets Manager `giano-dev-sponsorship-signer-key`, mirrored from 1Password vault `Giano dev/stg`, note `secrets-dev`, field `sponsorship-signer-key` (a local key, class `testnet`) | `alias/giano-dev-sponsorship-signer-1` and `-2`, once the Terraform is applied | the *Sponsorship signer* tab of `dev`'s paymaster-admin |
| `stg` | Secrets Manager `giano-stg-sponsorship-signer-key`, mirrored from vault `Giano dev/stg`, note `secrets-stg`, field `sponsorship-signer-key` (`local`, class `testnet`) | `alias/giano-stg-sponsorship-signer-1` and `-2`, once the Terraform is applied | the *Sponsorship signer* tab of `stg`'s paymaster-admin |
| `prd` | Secrets Manager `giano-prd-sponsorship-signer-key`, mirrored from vault `Giano prd`, note `secrets-prd`, field `sponsorship-signer-key` (`local`, class `testnet`) | `alias/giano-prd-sponsorship-signer-1` and `-2`, once the Terraform is applied | the *Sponsorship signer* tab of `prd`'s paymaster-admin |

`stg` and `prd` are not deployed yet (`infra/versions.json`). Before `prd` declares the `production`
class, it must switch to a pool key, and its environment must stop naming a local key: wallet-api
refuses `local` in that class. The pool keys of `prd` are in scope, so each one needs a
[form 2](#form-2-a-key-generated-inside-kms) ceremony record before its address is registered.

### Canonical deployers

The canonical deployers do not go through the ceremony. They are created by the development team and
stored in 1Password:

- **Two keys.** One owns the mainnet salts and one the testnet salts, so a testnet adoption never
  touches the mainnet key. They are independent random keys, never one key or two derived from a
  common seed, and `deploy/config.ts` refuses equal addresses. Local chains use a fixed placeholder
  (`0x…dEaD`, impersonated) that has no key at all.

  | Deployer | `deploy/config.ts` | 1Password item |
  |----------|--------------------|----------------|
  | Mainnet canonical deployer | `DEPLOYERS.mainnet` | not created yet; the PR that sets the address names it here |
  | Testnet canonical deployer | `DEPLOYERS.testnet` = `0xBf8e1e80ac0687f2dd0b2909f5a68E3f6d5c41B5` | "Giano testnet canonical deployer" (`e3qllwnkvbddzri6b3sydqbqiy`), vault `rmoav4cdxbugtukys6m2folzoa`. Created 2026-11-16 with `multichain-keygen 2.0.0` (`--rng openssl`), piped straight into 1Password |

- **Use.** Load the key for the chain's class from its 1Password item into the environment of the
  deploying shell only, for the run (`CANONICAL_DEPLOYER_PRIVATE_KEY` for the guided wizard,
  `DEPLOYER_PRIVATE_KEY` for `deploy:cli`). Never write it to a file in the repository, a dotenv
  file, a client's configuration or a deployment record; the deploy tooling never prints or records
  it. A testnet run takes the testnet key, never the mainnet one.
- **Mainnet guard.** A mainnet deployment signed by any key other than the mainnet canonical deployer
  lands on that key's own addresses. The wizard treats it as a deviation: it warns, names every
  affected contract and requires a typed confirmation, and the deployment record keeps it.
- **Funding.** Keep only enough gas on the key for the adoption at hand. Top it up per run rather than
  holding a balance.
- **Address.** Setting a deployer address in `deploy/config.ts` sets the deterministic addresses of
  that class; no local-chain or devnet address moves. The PR names the 1Password item that holds the
  matching key, and no ceremony record is needed.
- **Loss or leak.** A leaked key cannot touch any contract already deployed. It is still serious,
  because CREATE3 addresses do not depend on the code placed at them. On any chain of its class not
  yet adopted, whoever holds the key can put their own code at the canonical wallet implementation
  and factory addresses. Every user's wallet address on that chain, which is the same address the
  user has everywhere else in the class, is then controlled by that code, and anything sent to it
  there can be taken. Treat a leak as an incident:
  1. Tell users not to receive assets on chains Giano does not serve.
  2. Create a new key and update `deploy/config.ts`.
  3. Accept that every chain adopted afterwards gets the new key's addresses (or a per-chain
     override), so wallet addresses there no longer match the class's other chains.

## Runbook

An in-scope key comes from one of two ceremony forms, unless a self-hosted TEE install creates it
[inside the TEE](#keys-of-a-self-hosted-tee-install). Both are ABIP-8 ceremonies, and both end with
the same record and the same publication (steps 3 to 5).

### Form 1: a key from `multichain-keygen`

For the bundler executor, the timelock proposer and executor keys, the immediate role holders and
the paymaster operator. Not for the bundler executor of a self-hosted TEE install: its operator creates
that key [inside the TEE](#keys-of-a-self-hosted-tee-install). DevOps:

1. **Runs the ceremony** as ABIP-8 describes, on a clean VM, with `multichain-keygen generate --type evm
   --rng openssl --quiet`. Do not use HD or mnemonic derivation, unless an approved exception is
   recorded.
2. **Pipes the key straight into its store**, without displaying it or writing it to disk:

   | Key | Store | Item / field |
   |-----|-------|--------------|
   | Bundler executor | `Giano prd` vault, note `secrets-prd` | `alto-executor-key` (bump its `version`; `infra/iac/asm.tf` mirrors it) |
   | Timelock proposer / executor, paymaster operator | `Giano prd` vault | one item per key |

### Form 2: a key generated inside KMS

For the sponsorship signer of a Hosted Deployment. KMS generates the private key, and the key never
leaves KMS: no one sees it, so no clean VM is needed. DevOps:

1. **Applies the `infra/iac` Terraform** in the workspace. `kms.tf` creates
   `var.sponsorship_signer_keys` keys (2 by default), each an `ECC_SECG_P256K1` key with key usage
   `SIGN_VERIFY` and the alias `alias/giano-<workspace>-sponsorship-signer-<n>`. The key policy lets
   the account administer the key and read its public key. Only wallet-api's task role may call
   `kms:Sign`, so the key policy gives DevOps no way to sign. A key administrator can still rewrite
   the key policy (`kms:PutKeyPolicy`) and grant itself `kms:Sign`, so key administration is as
   trusted as signing. CloudTrail logs each policy change. Restricting key administration to named
   roles is a follow-up. ECS also gives the task role to every container in wallet-api's task. When
   Datadog is on (`stg` and `prd` by default), the Datadog Agent and FireLens sidecars can therefore
   call `kms:Sign` too. Signing in a task without sidecars is a follow-up (`kms.tf`).
2. **Reads each new key's ARN and address.** The address is the last 20 bytes of the keccak256 hash
   of the key's 64-byte public point. With the AWS CLI and Foundry's `cast`:

   ```sh
   KEY_ARN=$(aws kms describe-key --key-id alias/giano-<workspace>-sponsorship-signer-<n> \
     --query KeyMetadata.Arn --output text)
   PUB=$(aws kms get-public-key --key-id "$KEY_ARN" --query PublicKey --output text \
     | base64 --decode | tail -c 64 | xxd -p -c 64)
   HASH=$(cast keccak "0x$PUB")
   cast to-check-sum-address "0x${HASH:26}"
   ```

   The *Sponsorship signer* tab gives the same address when a platform admin selects **Check** with the
   key ARN. Use the tab as a second check, not instead of the command.

### Then, for both forms

3. **Record the ceremony** on a Notion page that uses the ABIP-8 template. Until Giano has its own
   teamspace, file it under the `Giano` coordination page ([`AGENTS.md`](../AGENTS.md) → Notion). The
   record holds the **public address**, never the private key. For form 2, it also holds the key ARN,
   the alias and the workspace.
4. **Publish the address** to the service owner, the tech lead in `AGENTS.md`, so the key in use can
   be checked against the ceremony record. Per key:
   - **Sponsorship signer:** the signer admin adds the address on each paymaster in the *Paymaster*
     tab (`addSigner`, `SIGNER_ADMIN_ROLE`), and a platform admin switches to the key in the
     *Sponsorship signer* tab. The [rotation runbook](SPONSORSHIP-SIGNER-RUNBOOK.md) gives each
     step. Signer admin is an immediate role, so the timelock does not delay it. Where
     paymaster-admin has the platform API, the wallet with `SIGNER_ADMIN_ROLE` must also be a
     platform admin and sign in with it: the console reads nothing before that.
   - **Bundler executor and operator:** fund the address on each chain, and watch its balance
     (`giano.chain.balance`).
5. **Rotate** an in-scope key that was generated outside a ceremony, or that the development team has
   seen. Do it with a new ceremony, then move every on-chain role to the new address, then destroy the
   old key (ABIP-8 "Migration / Adoption"). For the sponsorship signer, switch to another key of the
   pool with the [rotation runbook](SPONSORSHIP-SIGNER-RUNBOOK.md). A key beyond the pool is a
   Terraform change and a new form 2 record.

   A service key of a [self-hosted TEE install](#keys-of-a-self-hosted-tee-install) needs no ceremony,
   so do not rotate it only because it has none. Replace it when it was created outside the TEE, when it
   left the TEE unencrypted, or when a person has seen it. The operator creates the new key inside the
   TEE, with no ceremony, moves to its address, and destroys the old key.

## What the repository does to keep it this way

- `deploy:cli core` / `testing` without `DEPLOYER_PRIVATE_KEY` only verify. Every contract must
  already be in place with a release's code, and a missing one fails: adopting a chain needs the
  class's canonical deployer, which the development team operates. The `giano-contracts-deployer`
  image and the Helm pre-install Job run that way, and never ask for the key.
  The Helm Job loads no Secret, and the chart's `values.yaml` says never to give it the key.
- The developer-facing docs mark `DEPLOYER_PRIVATE_KEY=…` commands as local/testnet operator commands,
  or as canonical-deployer runs that take the key from 1Password: `packages/contracts/README.md`,
  `specs/INFRASTRUCTURE.md` §13.1, `specs/INTEGRATION.md`, `specs/DEVELOPER-GUIDE.md` and
  `specs/CHAIN-ADOPTION.md`. On local chains, `--impersonate` (or `DEPLOYER_IMPERSONATE=true`) needs no
  key at all.
- wallet-api refuses an in-process sponsorship signer in the `production` deployment class, except in a
  self-hosted TEE install (`GIANO_KEY_CUSTODY=tee`). There it refuses a KMS key, in every class.
- The key policy of each sponsorship signer key in `infra/iac/kms.tf` grants `kms:Sign` to
  wallet-api's task role only, and `prevent_destroy` keeps a plan from deleting a key. This has two
  limits. A key administrator can rewrite the key policy (`kms:PutKeyPolicy`) and grant itself
  `kms:Sign`. When Datadog is on, the Datadog Agent and FireLens sidecars share the task role. Both
  are follow-ups
  ([Form 2](#form-2-a-key-generated-inside-kms)).
- The development team has no read access to the `Giano prd` 1Password vault. That is enforced in
  1Password, not here, and is confirmed by DevOps.
