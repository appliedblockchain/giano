---
"@appliedblockchain/giano-contracts": patch
---

`gianoAddresses` lists the release v4 paymaster implementation (`0x577B71bA7e635290b86D46806b055Aac2d53CC36`, at the same address on every chain) for Base Sepolia, Ethereum Sepolia and iron-kestrel. The three testnet paymaster proxies (`0xb2C7081be89D88f1da020530Ebd5c14b8871615a`) were upgraded to it through their timelocks, and the deployment records `deployments/84532.json`, `11155111.json` and `19874.json` carry the upgrade target and the paymaster implementation.
