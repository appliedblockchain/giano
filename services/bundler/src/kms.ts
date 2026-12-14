import { AwsKmsKeyProvider } from "@appliedblockchain/giano-evm-hsm/aws";
import type { KeyProvider } from "@appliedblockchain/giano-evm-hsm/core";
import { parseKmsKeyArn } from "./kms-key-arn.js";
import { KMS_CALL_DEADLINE_MS } from "./lanes.js";

/**
 * The AWS KMS key provider of an executor lane (OpenSpec `hsm-signing-keys`, design D5). Credentials
 * come from the AWS SDK's default chain, which on ECS is the task role; the region comes from the key
 * ARN, which `loadConfig` has checked. `resolveLanes` adds the deadline and the `KeyServiceError`.
 */
export function awsKmsKeyProvider(
	keyRef: string,
	deadlineMs = KMS_CALL_DEADLINE_MS,
): KeyProvider {
	return new AwsKmsKeyProvider({
		keyId: keyRef,
		region: parseKmsKeyArn(keyRef)?.region,
		// The SDK's own timeouts end a stalled request; the deadline stops the caller waiting.
		clientConfig: {
			requestHandler: {
				connectionTimeout: deadlineMs,
				requestTimeout: deadlineMs,
			},
		},
	});
}
