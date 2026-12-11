# Design

## Context

See proposal.md for the motivation. The facts that shape the approach:

- wallet-api already has the signer boundary. `HsmSignerAdapter` (`keyId`, `getAddress`, `signDigest`, `ping?`) and
  `createHsmSponsorshipSigner` live in `src/services/sponsorship-signer.ts`. The signer builds the EIP-712 digest itself
  and asks the adapter only for a 65-byte signature. `buildApp` accepts `hsmSignerAdapter`, and `createSigner` throws
  when `hsm` has none. The gap is only that `src/index.ts` passes none and no adapter exists.
- The outage path also mostly exists. `SponsorshipSigner.health()` feeds `/readyz` and
  `GET /v1/platform/chains`, and a signing error already becomes `temporarily-unavailable`
  (`sponsorship-service.ts`). But `createHsmSponsorshipSigner.health()` falls back to `getAddress()`, and an
  address cached after the first call would always answer "ok".
- The ALB and ECS check wallet-api's `/healthz`, not `/readyz`. A `/readyz` 503 does not restart a task.
- Nothing checks today that the signer's address is in the paymaster's signer set. `paymaster-contract.ts` already
  reads `isSigner(address)`. A missing address shows up only later, as an EntryPoint rejection of every sponsored
  operation.
- The bundler builds `PrivateKeyAccount`s in a synchronous `loadConfig` (`config.ts`), and the type runs through
  `registry.ts` and `submitter.ts`. The lane pool (`idle`, `waiting`, `acquire`, `release`) is one array per chain.
  The only signing call is `executor.signTransaction(...)` in `send`, used for the first broadcast, re-pricing and
  cancellation.
- `evm-hsm` (toolbox, version 2.0.2) is four small ESM packages: `core` (`KeyProvider`, `HsmSigner` with low-S
  normalisation and recovery-bit resolution, DER parsing, on `@noble/curves` and `@noble/hashes`), `aws`
  (`AwsKmsKeyProvider` on `@aws-sdk/client-kms`), `viem` (`toViemAccount`, a viem `LocalAccount` over an
  `HsmSigner`), and `mock` (an in-memory `KeyProvider` that makes real signatures). Its sources import with `.ts`
  extensions and use the toolbox's Biome style.
- Terraform: each service gets its own task role from `modules/aws/ecs-service` (output `task_role_arn`). The
  environment block of each service is plain HCL, and `GIANO_DEPLOYMENT_CLASS` and `SPONSORSHIP_SIGNER_KIND` are
  hard-coded for every workspace.

## Goals / Non-Goals

**Goals:**

- One implementation of "secp256k1 key in KMS", shared by wallet-api and the bundler.
- The KMS path is reached only by configuration, and the defaults change nothing for an existing deployment.
- The code can switch to the published `@appliedblockchain/evm-hsm-*` packages later by changing imports and one
  manifest, with no change to wallet-api or bundler logic.

**Non-Goals:**

- Azure Key Vault, CloudHSM or any other key service. The adapter boundary allows them later.
- Any change to the paymaster contract or to how signers are added and removed on it.
- A bundler deployment class or a bundler refusal of local keys.
- Applying the Terraform, or switching any workspace to `hsm` (decided later, see proposal).

## Decisions

### D1. One private workspace package holds the copied code

`packages/evm-hsm`, named `@appliedblockchain/giano-evm-hsm`, `"private": true`, with subpath exports `./core`,
`./aws`, `./viem` and `./mock`. The sources keep the toolbox's file layout (`src/core/*`, `src/aws/*`, …), so a
diff against upstream stays readable. The package README records the source commit of
`appliedblockchain/toolbox`, the upstream version (2.0.2) and the plan to replace it with the published packages.
The copy keeps the upstream tests.

Changes to the copy are limited to what Giano's tooling needs: Giano's Biome formatting, imports that its build
accepts, and the `ethers` adapters left out (Giano does not use ethers in services).

The package is added to the changeset `ignore` list, in the same way as the services, so it is never versioned or
published.

Alternatives considered:

- Four workspace packages, like upstream. More manifests and build steps for no gain while the code is a stopgap.
- Copying the files into each service. Two copies to keep in step, and the bundler and wallet-api could drift.
- Writing a new KMS adapter from scratch (DER parsing, low-S, recovery bit). About the same amount of code, but
  untested and not shared with other Applied Blockchain projects. The tech lead asked for the copy.

### D2. wallet-api adapter: a thin wrapper over `HsmSigner`

A new module `src/services/kms-signer-adapter.ts` exports `createKmsSignerAdapter({ keyRef, client? })`, which
returns an `HsmSignerAdapter`:

- `keyId`: the key reference, as given.
- `getAddress`: `HsmSigner.getAddress()` (cached after the first success; a key's address never changes).
- `signDigest(digest)`: `HsmSigner.sign(hexToBytes(digest))`, serialised as 65-byte `r ‖ s ‖ v` with
  `v = 27 + yParity`, which matches what `privateKeyToAccount().signTypedData` returns today.
- `ping`: an uncached `GetPublicKey` call, with its result kept for 5 seconds. `/readyz` and
  `GET /v1/platform/chains` then reach KMS at most once every 5 seconds for each task.

The region comes from the ARN, so no `AWS_REGION` variable is needed. Credentials come from the AWS SDK's default
chain, which on ECS is the task role.

`createHsmSponsorshipSigner` stays as it is. Its `health()` already calls `ping` when the adapter has one.

### D3. Configuration

wallet-api keeps its variable names. With `SPONSORSHIP_SIGNER_KIND=hsm`, `SPONSORSHIP_SIGNER_KEY_REF` must match a
KMS key ARN or alias ARN (`arn:<partition>:kms:<region>:<account>:key/<id>` or `…:alias/<name>`). `loadConfig`
refuses anything else. No new variable is needed while KMS is the only key service. A later key service can add a
provider variable without breaking this one.

The bundler gets `BUNDLER_EXECUTOR_KIND` (`local` default, `hsm`) and `BUNDLER_EXECUTOR_KEY_REFS`. The value `hsm`
matches wallet-api's term for "a key in a key service". `loadConfig` stays synchronous and returns executor
descriptions, not accounts: `{ kind: "local", privateKey }` or `{ kind: "hsm", keyRef }`. The accounts are built in
`index.ts`, because a KMS account needs a network call for its address.

### D4. wallet-api boot wiring and the signer-set check

`src/index.ts` builds the adapter before `buildApp` when `SPONSORSHIP_ENABLED` and the kind is `hsm`, and passes it
in. Building it makes no network call.

After chain verification, wallet-api reads the signer's address and, for each sponsoring chain that is `ready`,
calls `paymaster.isSigner(address)`. The result is kept on the chain registry entry as `signerRegistered`
(`true`, `false`, or unknown). The sponsorship service refuses with `temporarily-unavailable` (metric cause
`signer`) on a chain whose value is not `true`.

- `hsm` and `false` on any chain: log fatal with the chain, the paymaster and the address, and exit, like the other
  structural failures at boot.
- `local` and `false`: log a warning and start. The dev and e2e stacks register their local signer with a separate
  provisioning step that may run after wallet-api starts.
- Unknown (the chain or KMS is unreachable): start, and let the background prober check later.

The existing background prober (`chain-probe.ts`) also runs the check on every pass for each sponsoring chain. It
is one `eth_call` per chain per interval. It finds a chain that recovered, a KMS that recovered, and an address that
was removed from the signer set while wallet-api was running. A change of value is logged once, at error level for
`false`.

Alternative considered: refuse start-up for `local` too. Rejected because it changes the start-up order of the dev,
e2e and demo stacks, and `local` is never used where the funds are real.

### D5. Bundler lanes hold a `LocalAccount` and an availability flag

`PrivateKeyAccount` becomes viem's `LocalAccount` everywhere. `signTransaction` is the only method the bundler
calls, and both account types have it.

At boot, `index.ts` resolves the executor descriptions into lanes. A local key becomes a `privateKeyToAccount`. A
KMS key becomes `createAwsKmsViemAccount`, which fetches the address once. A KMS key that does not answer within a
short timeout becomes an unavailable lane with an unknown address. The bundler starts anyway.

Each chain's submitter keeps the idle pool but takes only available lanes from it:

- A signing error in `send` marks the lane unavailable, releases it, and `submit` tries the operation once more on
  another lane (`acquire` again). If none is available, the request fails with the same error the client gets today
  for an internal failure.
- A signing error during re-pricing leaves the pending transaction as it is. The watch loop tries again at the next
  interval, as it does for a node error.
- A background check every 30 seconds calls `GetPublicKey` for each unavailable KMS lane. A lane that answers
  returns to the pool. A lane with an unknown address gets its address then.

Availability is shared across chains, because a key is shared across chains (`config.ts`, "One lane per key on every
chain"). `/health` and `giano_executors` gain an `available` field for each lane, and `/health` answers 503 while no
lane is available.

Duplicate addresses: the check that refuses the same key twice moves to after the addresses are known, so two ARNs
that name the same key (a key ARN and an alias of it) are also refused.

### D6. Terraform

- `kms.tf` gains `aws_kms_key` resources with `customer_master_key_spec = "ECC_SECG_P256K1"` and
  `key_usage = "SIGN_VERIFY"`: one for the sponsorship signer and `var.bundler_executor_lanes[workspace]` for the
  executors, each with an alias (`alias/<prefix>-sponsorship-signer`, `alias/<prefix>-executor-<n>`).
  `deletion_window_in_days = 30` and `prevent_destroy`, because losing a key loses its address.
- The key policy lets the account administer the key and lets only the one service's task role call `kms:Sign` and
  `kms:GetPublicKey`. An `aws_iam_role_policy` on each task role grants the same two actions on its own keys only.
  The module gains a `task_role_name` output for this.
- New per-workspace maps: `giano_deployment_class`, `sponsorship_signer_kind`, `bundler_executor_kind`. Every
  workspace keeps `testnet`, `local`, `local`. When the kind is `hsm`, the environment gets the key ARNs and the
  task loses the matching Secrets Manager secret. When it is `local`, nothing changes.
- Keys are created in every workspace, so a workspace can switch by changing one map value. An unused key costs
  about one US dollar a month.

### D7. PR stack

0. `openspec`: this change only, so the plan is reviewed before the code.
1. `feat(wallet-api)`: `packages/evm-hsm`, the KMS adapter, config, wiring, signer-set check, health.
2. `feat(bundler)`: executor kinds, `LocalAccount`, lane availability.
3. `feat(infra)`: KMS keys, IAM, per-workspace maps.
4. `docs`: rotation runbook, key inventory, `PAYMASTER-SPECS.md`, `INFRASTRUCTURE.md` D15 and R14. It also archives
   this change.

PR 0 is the bottom of the stack, and the code PRs build on it. A review change to the plan goes into PR 0, and the
PRs above are rebased.

The dependency commit (manifest and lockfile only) is the first commit of PR 1.

## Risks / Trade-offs

- [The copy drifts from upstream] → The README records the upstream commit. The copy changes only for format and
  build. Replacing it is a follow-up once the published packages install.
- [KMS latency adds to every sponsorship request, about 10 to 30 ms per `Sign`] → Accepted. One signature per
  request, the same as today.
- [KMS request quotas (`Sign` on ECC keys is shared per account and region)] → Giano's volume is far below the
  quota. The 5-second `ping` cache bounds the health traffic.
- [A KMS outage marks `/readyz` unavailable on every task] → `/readyz` is not the ALB or ECS check, so no task is
  restarted. Sponsored tenants cannot transact during the outage, which is the existing contract.
- [The bundler retries a failed signature on another lane, and a KMS fault for the whole account fails both] → The
  operation fails as it does for any internal error today, and the lanes return when KMS recovers.
- [Moving the bundler's duplicate check after the KMS calls] → Local keys are still checked in `loadConfig`, before
  any network call.
- [`prevent_destroy` blocks a workspace teardown] → Intended. Removing a key needs a deliberate code change.

## Migration Plan

1. Merge the stack bottom-up. Every default stays `local`, so no running environment changes behaviour.
2. DevOps applies the Terraform in a workspace. This creates the keys and the IAM policies only.
3. To switch a workspace (later, starting with `dev` for R6): register the sponsorship key's address on each
   paymaster, fund each executor key's address on each chain, then set the workspace's kind to `hsm` and apply.
4. Rollback: set the kind back to `local` and apply. The Secrets Manager keys are not deleted by this change, and
   the old signer address stays registered until the runbook's last step.

## Open Questions

- The number of executor lanes per workspace (`bundler_executor_lanes`). The current secret may hold one or more
  keys. Default 1, set from what DevOps holds.
- An alert on unexpected `kms:Sign` callers (CloudTrail or Datadog). A follow-up, owned by DevOps.
