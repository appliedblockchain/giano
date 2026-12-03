---
"@appliedblockchain/giano-wallet-core": minor
"@appliedblockchain/giano-wallet-kit": minor
---

A passkey added on-chain whose save failed can be saved later from the owner list, so leaving the "not saved yet" screen no longer leaves an owner that can never sign in.

- wallet-core: `listUnsavedAdditions(publicKeys)` on the management API, and the `UnsavedAddition` type: of the keys named, the ones this wallet deposited and never bound (`POST /v1/wallet/pending-additions/unsaved`).
- wallet-kit: `OwnerRow.unsaved` marks an on-chain owner the wallet holds such a key for, named as typed before the save failed while the controller knows it, and `saveUnsaved(row, name?)` binds it on the chains that list it, then reloads. A save refused as already used counts as saved, and a failed save sets no `error`. `ManagementState.unsavedUnknown` is true when wallet-api could not be asked.
- wallet-kit: adding an address reads the owner set of the wallet fixed when the change starts, never a fallback to the address being added.
