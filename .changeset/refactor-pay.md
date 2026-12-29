---
"@appliedblockchain/giano-paymaster-sdk": minor
"@appliedblockchain/giano-contracts": patch
---

paymaster-sdk: the calls an operator proposes through the timelock are now one catalogue, exported as `timelockCalls` (one builder per call, returning a `TimelockCallSpec`) with `encodeTimelockCall` to turn a spec into its target and calldata. The `propose*` methods, the operator CLI and the admin console build from it, and each sends the calldata it sent before. Inside the package the two clients share their read, send and log plumbing, the client and CLI files are split into modules, and the CLI is covered by tests that run it against a mock chain; no existing export, command, flag or output changes.

contracts: `paymasterAdminChainSectionSchema` now lists all seven fields the admin console's entrypoint reads from an entry's `paymasterAdmin` section (it listed two, and being strict refused a section with any of the other five: `timelockAddress`, `timelockDelays`, `explorerUrl`, `writeGasLimit`, `addresses`). Every section it accepted before is still accepted with the same result. Nothing in the repository parses with this schema, so no service behaves differently; the two fields it already had are unchanged.
