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
- `ping`: an uncached signing probe, with its result kept for 5 seconds. `/readyz` and
  `GET /v1/platform/chains` then reach KMS at most once every 5 seconds for each task. The probe calls `Sign` on a
  fixed probe digest and checks that the signature recovers to the cached address. A `GetPublicKey` call is not
  enough: it can succeed while `kms:Sign` is refused (a changed key policy, a throttled `Sign`), and readiness would
  then report "ok" while every signature fails. The probe digest is `keccak256` of a fixed text that names its use
  (`giano kms signing probe`). It can never be an EIP-712 digest (those hash a `0x1901` prefix) or a transaction
  signing hash, so the probe signature authorises nothing.

The region comes from the ARN, so no `AWS_REGION` variable is needed. Credentials come from the AWS SDK's default
chain, which on ECS is the task role.

Every KMS call (`Sign`, `GetPublicKey`) has a deadline of 5 seconds, the SDK's retries included. The adapter builds
its `KMSClient` with a connection timeout and a request timeout (the SDK's `requestHandler` options), and the caller
also stops waiting at the deadline. A call that misses the deadline fails like any other key-service error: the
sponsorship request gets `temporarily-unavailable`, and `ping` fails, so `/readyz` answers 503. A KMS call that stalls
therefore never holds a request, a ledger reservation or `/readyz` open. The bundler uses the same deadline (D5).

`createHsmSponsorshipSigner` stays as it is. Its `health()` already calls `ping` when the adapter has one.

### D3. Configuration

wallet-api keeps its variable names. With `SPONSORSHIP_SIGNER_KIND=hsm`, `SPONSORSHIP_SIGNER_KEY_REF` must match a
KMS key ARN (`arn:<partition>:kms:<region>:<account>:key/<id>`). `loadConfig` refuses anything else, an alias ARN
included. No new variable is needed while KMS is the only key service. A later key service can add a provider
variable without breaking this one.

Only key ARNs are accepted, not alias ARNs. Each service caches the key's address for the life of the process (D2,
D5). An alias can be moved to another key (`UpdateAlias`) while the process runs. The process would then sign with
the new key but keep the old address: wallet-api would put the old address in `paymasterData.signer`, the paymaster
would reject every sponsored operation, and an executor lane would send from an address whose nonce and balance it
does not track. A key ARN always names the same key. So a rotation changes the configured ARN and restarts the
service. It never moves an alias. The Terraform aliases (D6) are names for people only.

The bundler gets `BUNDLER_EXECUTOR_KIND` (`local` default, `hsm`) and `BUNDLER_EXECUTOR_KEY_REFS` (key ARNs only,
with the same rule). The value `hsm`
matches wallet-api's term for "a key in a key service". `loadConfig` stays synchronous and returns executor
descriptions, not accounts: `{ kind: "local", privateKey }` or `{ kind: "hsm", keyRef }`. The accounts are built in
`index.ts`, because a KMS account needs a network call for its address.

The self-hosted deployment templates must be able to select `hsm`. Today they cannot.
`deploy/helm/giano/templates/bundler.yaml` always sets `BUNDLER_EXECUTOR_PRIVATE_KEYS` from a required
`secretKeyRef`, and `deploy/docker-compose.infrastructure.aws.yml` requires it with `${…:?…}` and hard-codes
`SPONSORSHIP_SIGNER_KIND: local`. With the new rule that a mixed configuration refuses start-up, an operator who sets
`BUNDLER_EXECUTOR_KIND=hsm` would get a missing Secret key or the mixed-configuration error. So the Helm chart and the
AWS compose file make `BUNDLER_EXECUTOR_PRIVATE_KEYS` optional when the kind is `hsm`, and pass
`BUNDLER_EXECUTOR_KIND`, `BUNDLER_EXECUTOR_KEY_REFS`, `SPONSORSHIP_SIGNER_KIND` and `SPONSORSHIP_SIGNER_KEY_REF`
through. The defaults stay `local`, so an existing install renders the same environment as before.

### D4. wallet-api boot wiring and the signer-set check

`src/index.ts` builds the adapter before `buildApp` when `SPONSORSHIP_ENABLED` and the kind is `hsm`, and passes it
in. Building it makes no network call.

After chain verification, wallet-api reads the signer's address and, for each sponsoring chain that is `ready`,
calls `paymaster.isSigner(address)`. The result is kept on the chain registry entry as `signerRegistered`
(`true`, `false`, or unknown). wallet-api never exits because of this check.

- `hsm`: the sponsorship service refuses with `temporarily-unavailable` (metric cause `signer`) on a chain whose
  value is not `true`. For `false`, wallet-api logs the chain, the paymaster and the address at error level. The
  other chains, and the rest of wallet-api, keep serving.
- `local`: the check only warns and never blocks sponsorship. For `false`, wallet-api logs a warning with the chain
  and the address. The dev and e2e stacks register their local signer with a separate provisioning step that may run
  after wallet-api starts, so sponsorship there behaves as it does today.
- Unknown (the chain or KMS is unreachable): start, and let the background prober check later. With `hsm`, the chain
  is not sponsored until the value is `true`.

The existing background prober (`chain-probe.ts`) also runs the check on every pass for each sponsoring chain. It
is one `eth_call` per chain per interval. It finds a chain that recovered, a KMS that recovered, an address that was
added to the signer set after boot, and an address that was removed from the signer set while wallet-api was
running. A change of value is logged once, at error level for `false` with `hsm`.

Alternatives considered:

- Exit at boot when the `hsm` address is missing on any chain. Rejected. The signer set is on-chain state that can
  change while wallet-api runs, for example when a signer admin removes the key during an incident, or when a chain
  is added before its registration. After that, every restart, deploy or scale-out would crash in a loop, and all of
  wallet-api would stop for every tenant and chain, not only sponsorship on the one chain.
- Block sponsorship for `local` too until the value is `true`. Rejected because the dev and e2e stacks would refuse
  sponsorship for up to one prober interval after provisioning, and `local` is never used where the funds are real.

### D5. Bundler lanes hold a `LocalAccount` and an availability flag

`PrivateKeyAccount` becomes viem's `LocalAccount` everywhere. `signTransaction` is the only method the bundler
calls, and both account types have it.

At boot, `index.ts` resolves the executor descriptions into lanes. A local key becomes a `privateKeyToAccount`. A
KMS key becomes `createAwsKmsViemAccount`, which fetches the address once. Every KMS call has the same 5-second
deadline as in wallet-api (D2), the boot address fetch included. The bundler starts anyway when a KMS key does not
answer at boot.

**Key-service errors.** The bundler builds each KMS account over an `AwsKmsKeyProvider` that it wraps, so that every
error from a KMS call (an AWS SDK error, a network error, a missed deadline) reaches the submitter as one error type,
`KeyServiceError`. Only a `KeyServiceError` on an `hsm` lane changes the lane's availability. Any other error from
`signTransaction` (for example, a transaction field that the signer refuses) fails the operation with the internal
error, as today. The lane stays available, and the operation is not tried on another lane, because the same error
would repeat there. A `local` lane is never marked unavailable.

**Pending lanes.** A KMS key whose address is not known yet is a pending lane, not a lane with an unknown address.
A viem `LocalAccount` needs an address, and the bundler uses the address as the lane's identity everywhere:
`busySince`, `ExecutorStatus.address`, the `executorBalance` metric label, `simulate`, the balance reads in
`registry.ts`, and the estimator's simulation sender. So a pending lane is kept out of the lane list that the
submitters, the registry and the estimator use. It has no `busySince` entry, no balance read and no metric.
`/health` and `giano_executors` list it by its key reference, with `available: false`, in a separate `pendingLanes`
field, not in `executors`. wallet-api reads `giano_executors` in `src/routes/platform-chains.ts`, and its schema
(`lanesSchema`) requires an address, a balance and nonces on every `executors` entry. One entry without them would
make wallet-api drop the whole answer, the healthy lanes and the gas price included. The schema ignores unknown
fields, so the new `pendingLanes` field and the new `available` field on each entry keep the answer readable by the
current wallet-api. Showing them in `GET /v1/platform/chains` is a follow-up.

- When the background check (below) gets a pending lane's address, the bundler first runs the duplicate-address
  check against every other lane. A lane whose address equals another lane's stays out of service, and the bundler
  logs the two key references at error level. Otherwise the lane joins the lane list on every chain: its balance is
  read, its metric is set, and it goes to each chain's idle pool or to a waiting operation.
- The estimator simulates with the address of the first lane whose address is known, read at each call. While no
  lane has an address, an estimate fails with the internal error, like a submission.

**Lane pool.** Each chain's submitter keeps the idle pool, `acquire` and `release`, with these rules:

- `acquire` waits only while at least one lane of the chain is available but busy. When no lane is available, it
  rejects at once with the same error the client gets today for an internal failure. It never waits for a lane to
  return to service.
- When the last available lane becomes unavailable, every operation waiting in `acquire` on that chain is rejected
  in the same way.
- `release` does not put an unavailable lane in the idle pool and does not hand it to a waiting operation. It keeps
  the lane aside until the lane returns to service.
- A lane that returns to service goes, on every chain where no one holds it, to the first waiting operation or to
  the idle pool. On a chain where it is still held, it stays with its holder (see "Signing errors" below).

**Signing errors.**

- A `KeyServiceError` in `send`, during a first broadcast, marks the lane unavailable, releases it, and `submit`
  tries the operation once more on another lane (`acquire` again). If none is available, the request fails with the
  internal error.
- A `KeyServiceError` while the watch loop re-prices or cancels a pending transaction marks the lane unavailable, so
  it takes no new operation. The lane keeps watching its pending transaction, because that transaction's nonce
  belongs to its key. The pending transaction stays as it is, and the watch loop tries again at the next interval.
  The failed attempt does not count against `maxReplacements` or `MAX_CANCEL_BUMPS`. Today `watch` adds to
  `replacements` and `cancelBumps` before `send`, so each failed signature would use up the budget. The counters
  must go up only after the transaction is signed. In the same way, the operation is marked failed ("the transaction
  was cancelled") only after the cancellation is signed. A KMS outage longer than the whole budget then ends neither
  in a false "cancelled" result nor in a lane that stops trying after three cancel bumps.
- A background check every 30 seconds probes each unavailable or pending KMS lane. A pending lane first calls
  `GetPublicKey` to get its address. Then the check runs the same signing probe as wallet-api (D2): `Sign` on the
  fixed probe digest, and the signature must recover to the lane's address. Only a lane whose probe succeeds returns
  to service, so a key that answers `GetPublicKey` but refuses `Sign` stays out of service.
- A lane that returns to service is available again on every chain. On a chain where the lane is still held, by
  `submit` or by `watch` with a pending transaction, it stays with its holder. It goes to a waiting operation or to
  the idle pool only when the holder releases it. A lane therefore never has two holders on one chain, and two
  holders cannot pick nonces for the same key at the same time.

Availability is shared across chains, because a key is shared across chains (`config.ts`, "One lane per key on every
chain"). `/health` and `giano_executors` gain an `available` field for each lane with an address, and the
`pendingLanes` field described above. `/health` answers 503 while no lane is available.

Duplicate addresses: `loadConfig` refuses the same key ARN twice. Since only key ARNs are accepted (D3), two
different ARNs name two different keys, and two keys with the same address are not expected. The address check
still runs once the addresses are known, as a guard, because two lanes with one address would send with the same
nonce and replace each other's transactions. At boot, a duplicate refuses start-up. For a pending lane whose address
arrives later, a duplicate keeps that lane out of service (see "Pending lanes").

### D6. Terraform

- `kms.tf` gains `aws_kms_key` resources with `customer_master_key_spec = "ECC_SECG_P256K1"` and
  `key_usage = "SIGN_VERIFY"`: one for the sponsorship signer and `var.bundler_executor_lanes[workspace]` for the
  executors, each with an alias (`alias/<prefix>-sponsorship-signer`, `alias/<prefix>-executor-<n>`).
  `deletion_window_in_days = 30` and `prevent_destroy`, because losing a key loses its address. The aliases are
  names for people. No service is configured with an alias ARN (D3), and a rotation never moves an alias.
- Keys are generated inside KMS and are not exportable, also in `prd`. This is an allowed variant of the ABIP-8
  ceremony (spec `production-key-ceremony`): DevOps runs the Terraform apply that creates the key, and records it on
  a Notion page that uses the ABIP-8 template, with the key ARN and the address, and no private key. A change that
  configures such a key's address links that record, as for any in-scope key.
- The key policy has two statements. The account statement lists the key administration actions only (for example
  `kms:Describe*`, `kms:List*`, `kms:Put*`, `kms:Update*`, `kms:Enable*`, `kms:Disable*`, `kms:TagResource`,
  `kms:UntagResource`, `kms:ScheduleKeyDeletion`, `kms:CancelKeyDeletion`). It is not the usual root `kms:*`
  statement, and it does not list `kms:Sign`, `kms:GetPublicKey` or `kms:CreateGrant`. With a root `kms:*`
  statement, any IAM principal in the account with `kms:Sign` on `*` could sign as the paymaster signer or as an
  executor. The second statement lets only the one service's task role call `kms:Sign` and `kms:GetPublicKey`. An
  `aws_iam_role_policy` on each task role grants the same two actions on its own keys only. The module gains a
  `task_role_name` output for this.
- New per-workspace maps: `giano_deployment_class`, `sponsorship_signer_kind`, `bundler_executor_kind`. Every
  workspace keeps `testnet`, `local`, `local`. When the kind is `hsm`, the environment gets the key ARNs (never the
  alias ARNs) and the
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
  quota. The 5-second `ping` cache bounds the health traffic: at most one probe `Sign` every 5 seconds for each
  wallet-api task, and one every 30 seconds for each unavailable bundler lane.
- [A KMS outage marks `/readyz` unavailable on every task] → `/readyz` is not the ALB or ECS check, so no task is
  restarted. Sponsored tenants cannot transact during the outage, which is the existing contract.
- [The bundler retries a failed signature on another lane, and a KMS fault for the whole account fails both] → The
  operation fails as it does for any internal error today, and the lanes return when KMS recovers. Only a
  `KeyServiceError` is retried, so an error that would repeat on every lane takes no lane out of service.
- [A lane keeps a pending transaction through a long KMS outage] → The lane is unavailable for new work, keeps its
  re-pricing and cancellation budget, and goes on when KMS recovers. Its `busySince` age grows, so the stuck-lane
  check reports it, which is correct: the lane cannot move its nonce.
- [Moving the bundler's duplicate check after the KMS calls] → Local keys are still checked in `loadConfig`, before
  any network call.
- [`prevent_destroy` blocks a workspace teardown] → Intended. Removing a key needs a deliberate code change.

## Migration Plan

1. Merge the stack bottom-up. Every default stays `local`, so no running environment changes behaviour.
2. DevOps applies the Terraform in a workspace. This creates the keys and the IAM policies only. For an in-scope key
   (production), DevOps records the ABIP-8 ceremony page with the key ARN and the address.
3. To switch a workspace (later, starting with `dev` for R6): register the sponsorship key's address on each
   paymaster, fund each executor key's address on each chain, then set the workspace's kind to `hsm` and apply.
4. Rollback: set the kind back to `local` and apply. The Secrets Manager keys are not deleted by this change, and
   the old signer address stays registered until the runbook's last step.

## Open Questions

- The number of executor lanes per workspace (`bundler_executor_lanes`). The current secret may hold one or more
  keys. Default 1, set from what DevOps holds.
- An alert on unexpected `kms:Sign` callers (CloudTrail or Datadog). A follow-up, owned by DevOps.
