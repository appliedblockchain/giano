Groups 1 to 4 are the first PR, groups 5 to 7 the second, stacked on it (design D9).

## 1. Shared stack set-up

- [x] 1.1 Move the stack set-up of `e2e.yml` to `.github/actions/e2e-stack` and use it there. Verify with
  `node scripts/check-ci-gate.mjs`, `node scripts/check-ci-local.mjs` and a green E2E run on the PR (label `ci:full`)

## 2. Flow scripts and capture

- [x] 2.1 Add the lane format, `shot` for both themes, and `playwright.storybook.config.ts` with a `storybook:capture` script.
  Verify with `pnpm -F @appliedblockchain/giano-e2e typecheck`, and that an undeclared id is a type error
- [x] 2.2 Write the Connect lane against today's screens: new device, held passkey, signed in, passkey prompt, account ready
  (device-only and synced), name not saved, account mismatch, refused on this network, passkey device guidance. Verify that a
  local capture writes a light and a dark image for every screen not marked `unreachable`

## 3. Site

- [x] 3.1 Write `build-site.mjs`: validation, layout, arrows, theme switch, viewer, simulated, unreachable and "not captured"
  boxes, commit and date. Verify with `build-site.test.mjs`, run in `ci.yml` next to the other E2E script tests
- [x] 3.2 Review the built page in a browser, at desktop and phone width and in both themes. Verify that the lane reads left to
  right, that arrows do not cross a screen, and that no request leaves the page's host

## 4. Publishing

- [x] 4.1 Add `storybook.yml` (design D7). Verify with a `workflow_dispatch` run on the branch, once GitHub offers it there, or
  a temporary push trigger that is removed before review: the site is downloadable and nothing is deployed
- [x] 4.2 Verify the failure rules on the branch: with one broken selector the site is built and its screens say "Not captured
  in this build"; with no captures the build step fails
- [x] 4.3 Document local capture and build in `e2e/README.md`. Verify by following it on a clean checkout

## 5. The other lanes

- [ ] 5.1 Transaction and Signature lanes: described, batch, unexplained call, fee not covered, session ended; message, typed
  data, sign-in message and its warning. Verify with a local capture
- [ ] 5.2 Manage account lane: list, rename, add a passkey, pairing code, add an address, remove, owners that differ and repair,
  unreadable owners, not saved. Verify with a local capture
- [ ] 5.3 Second device and Member invite lanes, with the arrows between devices, and Review pending members. Verify with a
  local capture
- [ ] 5.4 Compare every component and flow step in `services/wallet-web/src/views` with the declared screens. Verify that each is
  captured, or marked `unreachable` with a reason

## 6. The pull-request check

- [ ] 6.1 Add `scripts/check-storybook.mjs` (design D8). Verify with `check-storybook.test.mjs`: each scenario of the
  requirement, and a run with no base
- [ ] 6.2 Add the `storybook-policy` job to `ci.yml` and to `ci-passed`, and its entry in `ci-local.jobs.mjs`. Verify with
  `node scripts/check-ci-gate.mjs` and `node scripts/check-ci-local.mjs`
- [ ] 6.3 Add a table to `e2e/README.md` that says which flow script covers which wallet view, and name it in the check's failure
  message. Verify that every file with a screen in `services/wallet-web/src/views` is in the table
- [ ] 6.4 Add the rule and the exemption to `AGENTS.md`. Verify that it says when the exemption may be used and when not

## 7. Integration

- [ ] 7.1 Run the whole capture in CI from the second PR's branch. Verify that the summary lists no missing screen, and record
  how long the run took in the PR description

## Workflow follow-up

- A repository admin sets Pages to deploy from GitHub Actions before the first PR is merged.
- After the first merge, check the published site and set its address as the repository's homepage.
