import type { LocalAccount } from "viem/accounts";
import { toViemAccount } from "../viem/index.js";

import { createMockSigner, type MockKeyProviderConfig } from "./index.js";

/**
 * Builds a viem `LocalAccount` that signs locally (no HSM) — a drop-in mock for
 * `createAwsKmsViemAccount` / `createAzureKeyVaultViemAccount`.
 *
 * Requires the optional peer dependencies `@appliedblockchain/evm-hsm-viem`
 * and `viem` to be installed.
 */
export function createMockViemAccount(
	config?: MockKeyProviderConfig,
): Promise<LocalAccount> {
	return toViemAccount(createMockSigner(config));
}
