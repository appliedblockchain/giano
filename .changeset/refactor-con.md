---
"@appliedblockchain/giano-contracts": minor
"@appliedblockchain/giano-paymaster-sdk": patch
---

The contracts package now exports the tenant-id codec (`toTenantId`, `toTenantUuid`, `isTenantUuid`, `isTenantIdHex`, `TenantIdHex`) and the paymaster health thresholds (`PAYMASTER_LOW_DEPOSIT_WEI`, `PAYMASTER_MIN_STAKE_WEI`). The paymaster SDK keeps its own names and errors for them and takes the values from the contracts package.
