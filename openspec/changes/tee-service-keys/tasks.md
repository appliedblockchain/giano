# Tasks

PR 1 holds only this OpenSpec change and has no task here. Groups 1 to 3 are PR 2. Group 4 is PR 3. The three PRs are one
stack. Push and open each PR only when the developer asks.

## 1. PR 2: wallet-api

- [x] 1.1 In `src/config.ts`, refuse a parsed `hsm` key when `GIANO_KEY_CUSTODY=tee` and sponsorship is enabled (design D1).
      Update the comments of `GIANO_KEY_CUSTODY` and `SPONSORSHIP_SIGNER_KEY_REF`. Verify: config tests show the refusal in
      `production` and in `testnet`, with a message that gives the TEE and not the ARN. They also show that a local key in a
      TEE starts, and that a KMS key outside a TEE starts.
- [x] 1.2 In `src/routes/platform-sponsorship-signer.ts`, answer the check with 409 `environment-chooses-signer` when
      `store.environmentChooses` (design D2). Share the error with the switch, and make its message fit both. Verify: a route
      test shows 409 for a KMS key and for the local key, with no call to the probe, and the generated OpenAPI document is up
      to date.
- [x] 1.3 Update the tests that assert the old rule: `test/sponsorship-signer.test.ts` ("accepts a KMS key ARN in a TEE
      install"), `test/platform-sponsorship-signer.test.ts` ("still reads the signer and checks a key") and
      `test/kms-signer-adapter.test.ts` (the TEE cases with a KMS key). Keep what else they check. Verify: the wallet-api
      tests and typecheck pass.

## 2. PR 2: docs and deployment files

- [x] 2.1 Add the general rule to `docs/key-ceremony.md`: the covered keys, the excluded keys, and what
      wallet-api enforces (design D3). Update the inventory rows of the sponsorship signer and the bundler executor. State
      the exception from the ceremony in the introduction and in Form 1, which today send every production bundler executor
      key to a DevOps ceremony, and in the *Key Ceremony* entry of `GLOSSARY.md`. Verify: the text covers each row of the
      table in design D3, each inventory row except the anvil dev keys is named as covered or excluded, no text sends a key
      that the rule covers to a ceremony, and an excluded production key still needs its ceremony.
- [x] 2.2 Update each other place that describes TEE custody: `docs/SPONSORSHIP-SIGNER-RUNBOOK.md`, the wallet-api README,
      `specs/DEVELOPER-GUIDE.md`, `specs/PAYMASTER-SPECS.md`, `specs/ARCHITECTURE.md`, `specs/INTEGRATION.md`,
      `GLOSSARY.md`, `deploy/docker-compose.reference.yml` and `deploy/helm/giano/values.yaml`. Verify: `git grep -nE
      "GIANO_KEY_CUSTODY|TEE"` finds no text that allows a KMS key or a key check in a TEE.
- [x] 2.3 In `specs/DEVELOPER-GUIDE.md`, "Rotate the signing key", give a TEE install its own steps, apart from "With the
      environment" (design D3). Create the new key inside the TEE, and register its public address. Accept no KMS key ARN.
      Run `verify:authorisation` only inside the TEE, because it reads the raw private key. Outside the TEE, check the
      registration by address, in the signer view or with `giano-doctor chain --signers <address>`. Say the same at each
      other place that tells an operator to run the script. Verify: `git grep -n "verify:authorisation"` finds no step that
      takes the key of a TEE install outside the TEE.

## 3. PR 2: release note and final check

- [x] 3.1 Add a changeset for `@appliedblockchain/giano-contracts` that states the new refusal to start. Verify: `pnpm
      changeset status` lists the package for a bump.
- [x] 3.2 Check PR 2 as a whole. Verify: `pnpm lint` passes, and so do the tests and typecheck of wallet-api.

## 4. PR 3: paymaster-admin

- [ ] 4.1 In `src/platform/SponsorshipSignerTab.tsx` and `src/lib/sponsorship-signer.ts`, disable the kind, the key ARN, the
      check and the switch when `environmentChoosesSigner` is true, and give the TEE as the reason. Verify: a test shows that
      the whole form is disabled in a TEE install and enabled outside one, and the paymaster-admin tests and typecheck pass.
- [ ] 4.2 Archive this change during the PR's finalize step. Also add the TEE exception to the Purpose of
      `openspec/specs/production-key-ceremony/spec.md`, because a delta cannot change a Purpose. Verify: `openspec
      validate --specs` passes.
