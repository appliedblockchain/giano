import type { LocalAccount } from "viem/accounts";
import { toViemAccount } from "../viem/index.js";

import { type AwsKmsKeyProviderConfig, createAwsKmsSigner } from "./index.js";

/**
 * Builds a viem `LocalAccount` backed by AWS KMS in one call.
 *
 * Requires the optional peer dependencies `@appliedblockchain/evm-hsm-viem`
 * and `viem` to be installed.
 */
export function createAwsKmsViemAccount(
	config: AwsKmsKeyProviderConfig,
): Promise<LocalAccount> {
	return toViemAccount(createAwsKmsSigner(config));
}
