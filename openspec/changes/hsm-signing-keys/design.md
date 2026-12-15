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
- The ALB and ECS check wallet-api's `/healthz`, not `/readyz`. A `/readyz` 503 does not restart a task. The Helm
  chart's readinessProbe uses `/readyz` today. This change points it at `/readyz?signer=skip` (D3).
- Nothing checks today that the signer's address is in the paymaster's signer set. `paymaster-contract.ts` already
  reads `isSigner(address)`. A missing address shows up only later, as an EntryPoint rejection of every sponsored
  operation.
- The sponsorship service reads the signer's address for `paymasterData.signer` and asks the signer for the
  signature in two separate steps (`sponsorship-service.ts`).
- wallet-api already keeps configuration that platform admins edit in the database. The chain relay policy
  (migration 0018, `services/chain-policy.ts`, `routes/platform-chain-policies.ts`) has a row with a `version` that a
  write must send in `If-Match`, an append-only history with the platform-admin session, a seed at boot, and a read
  for each operation, so every replica uses a change at once. The platform admins (`services/platform-admins.ts`)
  are seeded into an empty table once, and only platform admins change them after that. paymaster-admin has a
  *Relay policy* tab over these routes.
- paymaster-admin's *Paymaster* tab already adds and removes signers on a paymaster (`SignersCard`, which needs
  `SIGNER_ADMIN_ROLE`).
- `evm-hsm` (toolbox, version 2.0.2) is four small ESM packages: `core` (`KeyProvider`, `HsmSigner` with low-S
  normalisation and recovery-bit resolution, DER parsing, on `@noble/curves` and `@noble/hashes`), `aws`
  (`AwsKmsKeyProvider` on `@aws-sdk/client-kms`), `viem` (`toViemAccount`, a viem `LocalAccount` over an
  `HsmSigner`), and `mock` (an in-memory `KeyProvider` that makes real signatures). Its sources import with `.ts`
  extensions and use the toolbox's Biome style.
- Terraform: each service gets its own task role from `modules/aws/ecs-service` (output `task_role_arn`). The
  environment block of each service is plain HCL, and `GIANO_DEPLOYMENT_CLASS` and `SPONSORSHIP_SIGNER_KIND` are
  hard-coded for every workspace. `kms.tf` holds only the two symmetric keys for Secrets Manager and RDS.

## Goals / Non-Goals

**Goals:**

- One implementation of "secp256k1 key in KMS", which the bundler can reuse later (G60).
- A platform admin switches the sponsorship signer in paymaster-admin, with no DevOps request and no redeploy.
- A switch can never make sponsorship sign with a key the paymaster does not accept.
- The defaults change nothing for an existing deployment.
- The code can switch to the published `@appliedblockchain/evm-hsm-*` packages later by changing imports and one
  manifest, with no change to wallet-api logic.

**Non-Goals:**

- The bundler executor keys (G60).
- Azure Key Vault, CloudHSM or any other key service. The adapter boundary allows them later.
- Any change to the paymaster contract or to how signers are added and removed on it.
- A key per chain. One key signs for every chain, as today. The EIP-712 domain already separates the chains.
- Moving other environment variables to the database.
- Applying the Terraform, or switching any workspace to a KMS key (decided later, see proposal).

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
- Copying the files into wallet-api. The bundler (G60) would then need a second copy.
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
therefore never holds a request, a ledger reservation or `/readyz` open.

`createHsmSponsorshipSigner` stays as it is. Its `health()` already calls `ping` when the adapter has one.

Only key ARNs are accepted (`arn:<partition>:kms:<region>:<account>:key/<id>`), not alias ARNs, everywhere a key
reference is read: the environment (D3) and a switch (D5). wallet-api caches a key's address for the life of the process.
An alias can be moved to another key (`UpdateAlias`) while the process runs. The process would then sign with the
new key but keep the old address, and the paymaster would reject every sponsored operation. A key ARN always names
the same key. So a rotation changes the configured key ARN (D5) and never moves an alias. The Terraform aliases (D7)
are names for people only.

### D3. The active signer is a database row

The configuration follows the chain relay policy (migration 0018). Migration `0019` adds two tables:

- `sponsorship_signer`: one row (`id smallint PRIMARY KEY CHECK (id = 1)`), because one key signs for every chain.
  Columns: `kind` (`local` or `hsm`), `key_ref` (the KMS key ARN, NULL for `local`, with a check that it is set only
  for `hsm`), `address` (the signer's address, lower case), `version`, `updated_at` and `updated_by`
  (`platform-admin:<id>:<address>`).
- `sponsorship_signer_history`: append-only, with `action` (`update`), `actor`, `platform_admin_session_id`,
  `before`, `after` and `created_at`, like `chain_relay_policy_history`.

**No private key in the database.** A `local` row has no key reference. It signs with the private key in
`SPONSORSHIP_SIGNER_KEY_REF`, as today. wallet-api accepts a `local` row only when it has a local key
(`SPONSORSHIP_SIGNER_KIND=local` with a private key). The configuration decides whether wallet-api has a local key,
not the deployment class. `loadConfig` already refuses `local` in a production class, with one exception: a
self-hosted install (`GIANO_ENVIRONMENT=reference`) with `GIANO_KEY_CUSTODY=tee`, whose operator creates the key inside
a TEE. So a production deployment of Giano's own environments can only use `hsm`, and a production TEE install can
also use `local`.

**Precedence.** wallet-api never writes the row at boot. Only a platform admin's switch (D5) writes it. For each
sponsorship request, in an environment with an admin app, wallet-api takes the signer in this order:

1. The row, when one exists.
2. Otherwise, the signer that the environment names: `SPONSORSHIP_SIGNER_KIND` and `SPONSORSHIP_SIGNER_KEY_REF`, as
   before this change.
3. Otherwise, none: the signer is "not configured" (below). This is the case of `hsm` without
   `SPONSORSHIP_SIGNER_KEY_REF`, which wallet-api now accepts so that a platform admin can set the key (D5).
   `SPONSORSHIP_SIGNER_KEY_REF` therefore becomes optional with `hsm`. When it is set, it must still be a key ARN.

So a deployment keeps signing with its environment's key after the upgrade, with nothing written, and the first
switch writes the row. Its history entry records the environment's signer as `before`, so the view can say when that
key can be removed (D5).

**Once a row exists, the row decides,** in an environment with an admin app (every environment but `reference`,
`local-dev` and `local-sepolia`). wallet-api does not read `SPONSORSHIP_SIGNER_KIND` or `SPONSORSHIP_SIGNER_KEY_REF`
to choose the key then. When they name another key than the row, wallet-api logs a warning at boot with both, so an
operator who changes the environment variable learns that it has no effect. The boot reads the row only, and writes
nothing.

**In an environment with no admin app, the environment decides.** Three environments run no paymaster-admin, so no
one could switch the row there:

- `reference`, the Self-Hosted Deployment (the Helm chart and `docker-compose.reference.yml`);
- `local-dev` and `local-sepolia`, the local stacks of `docker-compose.dev.yml` and `docker-compose.chain.yml`. They
  run no console at all, so wallet-api registers no platform routes there.

The entry of each of these environments in `environments.ts` marks that the environment chooses the signer. No new
variable is needed. In these environments:

- Each replica signs with the key from its own environment, as today. Its address goes in `paymasterData.signer`, the
  signer-set check (D4) uses it, and `/readyz` reports its health.
- wallet-api never reads or writes the row there.
- A switch through the platform API is refused (D5), because it would have no effect.
- So the documented rotation of a Self-Hosted Deployment stays as it is: register the new key on chain, set
  `SPONSORSHIP_SIGNER_KEY_REF` and roll, then remove the old key. During the roll, old and new replicas each sign with
  their own key, and both are registered.

Alternatives considered:

- Environment variables override the row, as `GIANO_CHAINS` and `USEROP_*` override the relay policy. Rejected. The
  Terraform sets `SPONSORSHIP_SIGNER_KIND` for every workspace, so the admin app could never switch the key there,
  and a switch would again need DevOps and a redeploy, which is what the tech lead asked to remove. Only an
  environment with no admin app keeps the environment's choice (above).
- A seed at boot: when the table is empty, wallet-api writes the row from the environment, with a `seed` history
  entry. Rejected by the developer: wallet-api does not write configuration at boot. The precedence above gives the
  same signer with no write, and needs no retry when KMS does not answer at boot, and no care for replicas that
  start together.
- A row inserted by hand, or by the init step, before the first boot. Rejected: every new database would need the
  step, the local stacks and the test suite included, and a deployment would refuse sponsorship until it ran.
- A seed from a committed file per environment, like the bootstrap platform admins (`environments.ts`). Rejected: a
  workspace's KMS key ARN is known only after the Terraform apply, and the local private key must stay in the
  environment anyway.

**Each request reads the row and signs with one key,** in an environment with an admin app. A sponsorship request reads
the row once (one read by primary key, like the relay policy's read for each operation). That one read gives the kind,
the key ARN and the address. With no row, the request uses the environment's signer (above), and its address is the
key's own. The request puts the row's address in `paymasterData.signer` and signs with the signer for
that row. So a switch between the two steps cannot give an authorisation whose signature comes from another key than the
address it names. Every replica uses a new row from its next request, with no restart and no cache to clear.

- wallet-api keeps one KMS adapter for each key ARN for the life of the process. The adapter caches the address and
  the 5-second `ping` result (D2), so a switch back to an earlier key reuses them.
- Before it signs, wallet-api checks that the signer's address equals the row's address: the KMS key's address for
  `hsm`, the local key's address for `local`. When they differ (a row edited by hand, or a local key changed in the
  environment of one replica), the request is refused with `temporarily-unavailable`, and wallet-api logs the two
  addresses at error level. A platform admin fixes it with a switch (D5), which writes the address again.
- With no row and no signer in the environment, the signer is "not configured": `/readyz` reports the sponsorship
  signer unavailable, and a sponsorship request is refused with `temporarily-unavailable`.
- `/readyz`, `GET /v1/platform/chains` and the platform signer view (D5) report the health of the active signer: the
  row's, or with no row the environment's.

**Readiness on Helm.** `/readyz` keeps its 503 when the signer is unavailable, for monitoring and for
`provision-sponsorship`, which waits for it. No platform takes a wallet-api instance out of service because of the
signer. `/readyz` takes an optional query parameter `signer=skip`: it then runs the database check and the "at least
one ready chain" check, and leaves out the signer check. The Helm chart's readinessProbe moves from `/readyz` to
`/readyz?signer=skip` (PR 1). With plain `/readyz`, Kubernetes would remove every pod from the Service during a KMS
outage, or while an `hsm` deployment has no key, because every pod shares the signer. All of wallet-api would then
stop for every tenant, not only sponsorship, and no one could reach the route that sets the key. With `/healthz`,
Kubernetes would keep a pod that lost its database or every chain in the Service. The probe does not call KMS, so the
default timeout fits. The ALB and ECS keep checking `/healthz`, on purpose (see the risk list).

Alternatives considered:

- Cache the row in each replica and reload it on a timer, or with Postgres `LISTEN/NOTIFY`. Rejected: a timer delays
  a switch on each replica, and `NOTIFY` adds a connection and a reconnect path. A read by primary key is small next
  to the request's other reads, and the relay policy already reads its row for each operation.

### D4. The signer-set check

After chain verification, wallet-api reads the row's address and, for each sponsoring chain that is `ready`, calls
`paymaster.isSigner(address)`. The result is kept for each chain and each version of the row: `true`, `false`, or
unknown. A result never applies to another version, even one with the same address. Otherwise a switch from A to B
and back to A would let a replica reuse a result for A from before the switches: an old `false` would refuse
sponsorship after a valid switch, and an old `true` would sponsor a chain that the switch left unconfirmed. In an
environment with no admin app, where the row does not choose the key (D3), the result is kept for each chain and the
replica's own address. wallet-api never exits because of this check.

- `hsm`: the sponsorship service refuses with `temporarily-unavailable` (metric cause `signer`) on a chain whose
  value for the row's address is not `true`. For `false`, wallet-api logs the chain, the paymaster and the address at
  error level. The other chains, and the rest of wallet-api, keep serving.
- `local`: the check only warns and never blocks sponsorship. For `false`, wallet-api logs a warning with the chain
  and the address. The dev and e2e stacks register their local signer with a separate provisioning step that may run
  after wallet-api starts, so sponsorship there behaves as it does today.
- Unknown (the chain or KMS is unreachable): start, and let the background prober check later.

The existing background prober (`chain-probe.ts`) runs the check on every pass for each sponsoring chain, with the row's
address and version at the time of the pass. It is one `eth_call` per chain per interval. It finds a chain that
recovered, a KMS that recovered, an address that was added to the signer set after boot, and an address that was removed
from the signer set while wallet-api was running. A change of value is logged once, at error level for `false` with
`hsm`.

**After a switch.** The replica that wrote the switch keeps the results of its pre-check (D5). Another replica has no
value yet for the new version. So when a sponsorship request finds the value unknown for the row's version on its
chain, it checks `isSigner` for the row's address itself, with the chain's read deadline, before it signs. Requests on
the same chain and version share one check. A check that answers after a newer version was read never sets the value
of the newer version. With `hsm`, a check that fails or does not answer refuses the request with
`temporarily-unavailable`. Without this, the other replicas would refuse every sponsorship for up to one prober
interval after each switch.

Alternatives considered:

- Exit at boot when the `hsm` address is missing on any chain. Rejected. The signer set is on-chain state that can
  change while wallet-api runs, for example when a signer admin removes the key during an incident, or when a chain
  is added before its registration. After that, every restart, deploy or scale-out would crash in a loop, and all of
  wallet-api would stop for every tenant and chain, not only sponsorship on the one chain.
- Block sponsorship for `local` too until the value is `true`. Rejected because the dev and e2e stacks would refuse
  sponsorship for up to one prober interval after provisioning, and `local` is never used where the funds are real.

### D5. Platform API: read, check and switch the signer

Three routes, with the platform-admin session and the per-session rate limit of the other platform routes:

- `GET /v1/platform/sponsorship-signer`: the active signer (D3, "Precedence"): the row (kind, key ARN, address,
  `updatedAt`, `updatedBy`, with `source` `stored`), or with no row the environment's signer (`source`
  `environment`, with no `updatedAt` or `updatedBy`), or null when there is neither; the version, 0 when there is no
  row; the signer's health; for each sponsoring chain, its paymaster and whether the active address is a signer there
  (`true`, `false` or `null` for unknown); whether a `local` signer is available, with the local key's address; and
  the previous signer (below). In an environment with no admin app, the active signer is always the environment's.
- `POST /v1/platform/sponsorship-signer/check`: the same body as the switch. It runs the switch's checks and returns
  the key's address, the probe result and the registration on each chain. It writes nothing. paymaster-admin uses it
  to show the address of a new key, which a signer admin then registers on each paymaster.
- `PUT /v1/platform/sponsorship-signer`: the switch. The body is `{ "kind": "hsm", "keyRef": "<key ARN>" }` or
  `{ "kind": "local" }`, strict.
- `GET /v1/platform/sponsorship-signer/history`: the changes, newest first, 50 per page, with a `before` cursor, like
  the relay policy history.

**Switch rules,** in this order:

0. In an environment with no admin app (D3), the switch is refused with 409, because the environment chooses the key
   there. Only `reference` can have platform routes among them, when its operator sets a console domain. The read, the
   check and the history still work.
1. `If-Match` with the current version is required (428 without it, 412 for another version), like the relay policy.
2. The body is validated (400): an unknown field, a value that is not a key ARN (an alias ARN included), or `local`
   when wallet-api has no local key.
3. For `hsm`, the key must pass the signing probe (D2) within its deadline. This proves that KMS answers and that the
   task role may sign with the key. A key outside the Terraform pool (D7) fails here, because the task role may not
   sign with it. A failure refuses the switch with 422 and the reason.
4. For `hsm`, the key's address must be a signer on every sponsoring chain that answers. A chain that answers `false`
   refuses the switch with 422, naming each such chain and its paymaster. A chain that does not answer does not
   refuse the switch, so a platform admin can still rotate during an incident. The response lists it as unconfirmed,
   and sponsorship on that chain waits for the check (D4). For `local`, the registration is reported but does not
   refuse the switch, as in D4.
5. The row and a history entry are written in one transaction, which checks the version again. The checks above are
   network calls, so they run before the transaction and hold no row lock. With no row, the first switch inserts it
   (version 0 in `If-Match`), and its history entry's `before` is the environment's signer, or null when the
   environment names none. When the environment names a KMS key and KMS does not give its address, the first switch
   is refused with 503 (`environment-signer-unavailable`) and nothing is stored: a null `before` would hide the key
   that signed until then, and the view would give no previous signer and no `removableAfter`.

The response is the same view as `GET`. wallet-api logs the switch at info level with the actor, the old address and
the new address.

**Previous signer.** The view gives the signer that the last switch replaced, from the history: its kind, key ARN,
address, the switch time, and `removableAfter`. The view takes the newest history entry whose `before` address differs
from the active address. It skips an entry whose `before` address equals the active address, for example when a platform
admin saves the active key ARN again, or switches to `local` with the same address. Such an entry replaced no key that
could be removed. So the view never shows the active address as the previous signer, and with no such entry it shows no
previous signer. `removableAfter` is the switch time of the entry it takes plus the largest value that
`SPONSORSHIP_VALIDITY_SECONDS` may have (1800 seconds, the limit in `config.ts`) plus one minute. After the switch, no
replica signs with the old key, except a request that read the row just before the switch. Its `validUntil` counts
from the moment it read the row, not from when it signs, so its authorisation expires at most
`SPONSORSHIP_VALIDITY_SECONDS` after the switch, however long its later chain and database reads take. The view does not use the current
`SPONSORSHIP_VALIDITY_SECONDS` of the replica that answers. Replicas can run with different values, and the value can be
lowered after the switch, so the current value could give a time before an old authorisation expires. The limit covers
every value that any replica can have used. The minute is a margin for two clocks: the switch time is the history
entry's `created_at`, which Postgres sets at the start of the switch's transaction, on the database's clock, while
`validUntil` counts on the replica's clock. The minute covers the transaction's length and the clock difference between
the replicas and the database, so do not remove it. A rotation then waits about 31 minutes before the old address can be
removed, which is short next to the rest of a rotation. `GianoPaymaster` rejects an authorisation as soon as its signer
leaves the signer set, so removing the old address before `removableAfter` can fail operations already handed to a
client.

A stolen platform-admin session can only switch to a key that the task role may sign with and that is registered on
the paymaster, so it cannot bring in a key that the attacker holds. Where wallet-api has a local key (outside
production, or in a production TEE install), it can also switch to `local`. Every switch is in the history with the
session.

### D6. paymaster-admin: a *Sponsorship signer* tab

A tab for platform admins, next to *Relay policy*, over the D5 routes:

- The active signer: kind, key ARN, address, health, and who changed it and when. With no row, it shows the
  environment's signer. With no signer at all, it says why, from the view's `signerMissing`: sponsorship is not
  configured, or KMS does not give the address of the key the environment names.
- For each sponsoring chain: the paymaster and whether the active address is a signer, with a link to the
  *Paymaster* tab, where a signer admin adds or removes signers.
- The previous signer, with `removableAfter`. Before that time, the tab warns that removing its address from the
  paymaster can fail operations already in progress.
- A switch form: a key ARN, or `local` when wallet-api has a local key. *Check* calls the check route and shows the
  key's address and its registration on each chain. *Switch* sends the `PUT` with the version the tab read, after a
  confirmation that names the old and the new address.
- The history.

Every save reports its outcome on the page and in the browser console, as the *Relay policy* tab does. A refusal
shows wallet-api's message. A refusal is a 4xx, or a 503 `environment-signer-unavailable`: wallet-api stores nothing
then. Any other answer that is not a success leaves the outcome unknown: no answer at all, or another 5xx, which can
come after the write (wallet-api reads the view again before it answers) or from a proxy. The tab then says, on the
page until the next switch, that the signer may already be switched and to refresh before switching again. A new
switch from the old version is safe: wallet-api refuses it with 412 when the first one was stored.

### D7. Terraform

- `kms.tf` gains a pool of `aws_kms_key` resources for the sponsorship signer, `var.sponsorship_signer_keys[workspace]`
  keys (default 2: the active key and a standby key), with `customer_master_key_spec = "ECC_SECG_P256K1"` and
  `key_usage = "SIGN_VERIFY"`, each with an alias (`alias/<prefix>-sponsorship-signer-<n>`).
  `deletion_window_in_days = 30` and `prevent_destroy`, because losing a key loses its address. The aliases are names
  for people. No service is configured with an alias ARN (D2), and a rotation never moves an alias.
- Keys are generated inside KMS and are not exportable, also in `prd`. This is an allowed variant of the ABIP-8
  ceremony (spec `production-key-ceremony`): DevOps runs the Terraform apply that creates the key, reads its address
  with `aws kms get-public-key`, and records it on a Notion page that uses the ABIP-8 template, with the key ARN and
  the address, and no private key. A change that configures such a key's address links that record, as for any
  in-scope key.
- The key policy has two statements. The account statement lists the key administration actions only (for example
  `kms:Describe*`, `kms:List*`, `kms:Put*`, `kms:Update*`, `kms:Enable*`, `kms:Disable*`, `kms:TagResource`,
  `kms:UntagResource`, `kms:ScheduleKeyDeletion`, `kms:CancelKeyDeletion`). It also lists the actions that the
  Terraform itself needs on the key: `kms:GetKeyPolicy` and `kms:GetKeyRotationStatus`, which every plan reads, and
  `kms:CreateAlias` and `kms:DeleteAlias`, which the aliases need. With no root `kms:*` statement, an IAM policy
  cannot add an action that the key policy leaves out, so without them the apply fails at the alias and every later
  plan fails at the key. It also lists `kms:GetPublicKey`, so that DevOps can read a new key's address when it
  applies the Terraform and record it for the ceremony. A public key is not secret: the address is public on chain
  once it is registered. The statement lists each `Get` action by name, not `kms:Get*`, so it grants only what is
  needed. The account statement is not the usual root `kms:*` statement, and it does not list `kms:Sign` or
  `kms:CreateGrant`. With a root `kms:*` statement, any IAM principal in the account with `kms:Sign` on `*` could sign
  as the paymaster signer. The second statement lets only wallet-api's task role call `kms:Sign` (and
  `kms:GetPublicKey`). An `aws_iam_role_policy` on wallet-api's task role grants the same two actions on the pool's keys
  only. The module gains a `task_role_name` output for this.
- A switch between the pool's keys needs no Terraform change. A key beyond the pool is a Terraform change and a new
  ceremony record, which is right for a new production key.
- Keys are created in every workspace, so any workspace can switch in the admin app once the Terraform is applied.
  An unused key costs about one US dollar a month.
- No per-workspace map for the signer kind: the row holds it (D3). The Terraform keeps `SPONSORSHIP_SIGNER_KIND` as
  the signer before the first switch, and `GIANO_DEPLOYMENT_CLASS` stays hard-coded until G13.

### D8. PR stack

0. `openspec`: this change only, so the plan is reviewed before the code.
1. `feat(wallet-api)`: `packages/evm-hsm`, the KMS adapter, the key ARN rule, the stock entry point, the signer-set
   check and health, the Helm readinessProbe on `/readyz?signer=skip`, configured by the environment.
2. `feat(wallet-api)`: the signer row (D3), the per-address signer-set check (D4) and the platform routes (D5).
3. `feat(paymaster-admin)`: the *Sponsorship signer* tab (D6).
4. `feat(infra)`: the KMS key pool and IAM (D7).
5. `docs`: rotation runbook, key inventory, `PAYMASTER-SPECS.md`, `INFRASTRUCTURE.md` D15 and R14. It also archives
   this change.

PR 0 is the bottom of the stack, and the code PRs build on it. A review change to the plan goes into PR 0, and the
PRs above are rebased. PR 1 works on its own: before PR 2, the environment chooses the key, as today.

The dependency commit (manifest and lockfile only) is the first commit of PR 1.

## Risks / Trade-offs

- [The copy drifts from upstream] → The README records the upstream commit. The copy changes only for format and
  build. Replacing it is a follow-up once the published packages install.
- [KMS latency adds to every sponsorship request, about 10 to 30 ms per `Sign`] → Accepted. One signature per
  request, the same as today.
- [One more database read per sponsorship request] → A read by primary key, like the relay policy's read for each
  operation. Sponsorship already needs the database for the ledger, so a database outage adds no new failure.
- [KMS request quotas (`Sign` on ECC keys is shared per account and region)] → Giano's volume is far below the
  quota. The 5-second `ping` cache bounds the health traffic to at most one probe `Sign` every 5 seconds for each
  wallet-api task and key.
- [A KMS outage marks `/readyz` unavailable on every task] → plain `/readyz` is not the ALB, ECS or Helm readiness
  check. Helm checks `/readyz?signer=skip`, which leaves out the signer, so no task is restarted and no pod leaves its
  Service. Sponsored tenants cannot transact during the outage, which is the existing contract.
- [The ALB and ECS check `/healthz` only] → on AWS, a task that lost its database or every chain stays in service.
  This is on purpose, and it was so before this change. `/readyz` requires a ready chain, and ECS replaces a task
  whose check fails. A check on `/readyz` would then make ECS replace every task during a database or RPC outage.
  Helm keeps the database and chain checks through `/readyz?signer=skip`, because Kubernetes only takes a pod out of
  the Service and does not replace it.
- [A platform admin switches to a key the paymaster does not accept] → The switch is refused unless the key signs
  the probe and its address is a signer on every chain that answers. A chain that did not answer is not sponsored
  until the check confirms the address there.
- [A signer admin removes the old address too early] → The tab shows `removableAfter` and warns before it. The
  *Paymaster* tab already warns that a removal takes effect at once.
- [An operator changes `SPONSORSHIP_SIGNER_KEY_REF` after the first switch and expects a switch] → wallet-api logs a warning
  at boot, and the runbook says that the admin app is the only way to switch.
- [The code is rolled back to before PR 2 after a switch] → The environment chooses the key again. The runbook keeps
  the environment's key registered until the switch is final, and says to switch back in the admin app before a
  rollback.
- [`prevent_destroy` blocks a workspace teardown] → Intended. Removing a key needs a deliberate code change.

## Migration Plan

1. Merge the stack bottom-up. With PR 2, the table is empty, so each deployment keeps signing with its current
   `local` signer from the environment, and nothing is written. No running environment changes behaviour, and the
   deploy needs no manual step.
2. DevOps applies the Terraform in a workspace. This creates the key pool and the IAM policies only. For an in-scope
   key (production), DevOps reads each key's address with `aws kms get-public-key` and records the ABIP-8 ceremony
   page with the key ARN and the address.
3. To switch a workspace (later, starting with `dev` for R6): a platform admin checks a pool key in the *Sponsorship
   signer* tab to get its address, a signer admin registers that address on each paymaster in the *Paymaster* tab,
   and the platform admin switches. No redeploy.
4. Rollback: switch back in the tab, to the previous KMS key or, where wallet-api has a local key, to `local`. Keep
   the previous address registered until `removableAfter` of the last switch.

## Open Questions

- The number of pool keys per workspace (`sponsorship_signer_keys`). Default 2.
- An alert on unexpected `kms:Sign` callers (CloudTrail or Datadog). A follow-up, owned by DevOps.
