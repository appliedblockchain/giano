# For the next contract release

Changes to the Solidity sources that wait for the next release cut. Any edit under `src/` changes
the bytecode, so it changes the release fingerprints (`release-fingerprints.ts`) and the addresses
of the implementations, and it needs a new release under `releases/`. A clean-up is not worth a
release on its own: record it here, and make every recorded change in the release that next
changes the contracts for another reason. Remove an entry when its change is released.

This file is not published with the package (it is not in `files` in `package.json`).

## Recorded changes

### The misspelled storage constant in `MultiOwnable.sol` (B18)

`src/MultiOwnable.sol` names its ERC-7201 storage slot constant `MUTLI_OWNABLE_STORAGE_LOCATION`
(line 39, used at line 285). It should be `MULTI_OWNABLE_STORAGE_LOCATION`.

- The constant is `private`, so nothing outside the contract names it: no ABI, generated code or
  caller changes.
- Only the name changes. The slot value stays as it is, so the storage layout of every deployed
  wallet is unaffected and existing wallets can be upgraded to the corrected implementation.
- The compiled metadata hash changes with the source, so the bytecode, the fingerprints and the
  implementation addresses do. That is why the rename waits for a release cut.

Recorded by the `refactoring-breaking-changes` OpenSpec change, which left the Solidity sources
untouched.
