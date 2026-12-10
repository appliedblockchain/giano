---
"@appliedblockchain/giano-wallet-kit": minor
---

The management controller now says which owners are missing on which deployed network and can add them there. An owner added while the wallet was not deployed on a network was skipped there, and nothing added it later. `state.ownerPresence` lists every owner with the networks that list it (`listedOn`) and the deployed networks that do not (`missingOn`). When the sets differ, `state.repair` is the plan: the owners to add on each network, the networks the signed-in passkey cannot sign for (`blockedChains`), and owners the registry shows removed, which are never added back. `startRepairOwners()` opens a `repair` flow: the same pre-flight as the other owner changes, a confirm step that shows the exact plan and needs `acknowledge(true)` before `approve()`, then one consented, sponsored self-call per owner and network. The repair never removes an owner. `applyOwnerChange` takes an optional `chainIds` to change only those chains.
