# Version deferrals

A pin held back from its latest qualifying release (openspec: `dependency-freshness`). The weekly stale-pins run
(`.github/workflows/stale-pins.yml`) reports a pin as stale when a newer stable release is at least 7 days old, unless a
row below holds it. A row past its review date holds nothing, so the pin is reported again and the row is revisited.

- **Name:** the npm package, the action's `owner/repo`, or the tool name in `scripts/check-stale-pins.mjs` (`TOOLS`).
- **Held version:** the exact version pinned (`3.24.4`), or a major (`4.x`). A major still expects its newest release.
  Our own `@appliedblockchain/*` packages are compared with the workspace, which knows only their current version, so
  hold them at an exact version.
- **Owner:** one person. **Review-by:** `YYYY-MM-DD`, at most 180 days ahead.

| Name | Held version | Reason | Owner | Review-by |
|------|--------------|--------|-------|-----------|
| `wagmi` | 2.x | RainbowKit 2.2.11, its newest release, asks for wagmi `^2.9` (`packages/connector`, `services/custom-example`). Take wagmi 3 once a RainbowKit release supports it. | Giovanni Pinto | 2027-03-09 |
| `@changesets/cli` | 2.x | 3.x ignores `publishConfig` registries when it checks what is already published and reads the scope's registry from `.npmrc` instead. That was the blocker while the root `.npmrc` routed `@appliedblockchain` to npmjs; since #421 the root routes it to GitHub Packages, where our packages publish (#381), and only the private silent-data-gateway workspace routes it to npmjs. So that blocker may no longer hold. 3.x still needs `changesets/action` 2. The release path runs only on `main`, so move both in their own PR, checked first with `changeset publish-plan`. | Giovanni Pinto | 2027-03-09 |
| `changesets/action` | 1.x | 2.x requires Changesets CLI 3 (see `@changesets/cli`) and renames its inputs and outputs. | Giovanni Pinto | 2027-03-09 |
| `@openzeppelin/contracts` | 5.4.0 | 5.7.0 no longer has `__UUPSUpgradeable_init`, which `GianoPaymaster` calls, and any OpenZeppelin change moves the contracts' bytecode, release fingerprints and addresses. Take it with the next contract release. | Giovanni Pinto | 2027-03-09 |
| `@openzeppelin/contracts-upgradeable` | 5.4.0 | Moves with `@openzeppelin/contracts` (see there). | Giovanni Pinto | 2027-03-09 |
| `foundry` | 1.7.1 | One Foundry release builds the contracts (`determinism.yml`), runs the gas-budget tests, and serves the devnet, whose `state.json` snapshots must be regenerated with it and whose image's accepted findings (`security/accepted-findings.json`) name it. These move together in their own change. | Giovanni Pinto | 2027-03-09 |
