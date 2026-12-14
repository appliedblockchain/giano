/**
 * The KMS key ARN rule (OpenSpec `hsm-signing-keys`, design D3). The same rule as wallet-api's
 * `SPONSORSHIP_SIGNER_KEY_REF` (`services/wallet-api/src/services/kms-key-arn.ts`).
 *
 * Only key ARNs are accepted, never alias ARNs. The bundler caches each lane's address for the life of
 * the process, and an alias can be moved to another key while the process runs: the lane would then
 * sign with the new key but track the nonce and the balance of the old address. A key ARN always names
 * the same key, so a rotation changes the configured ARN.
 */

/** `arn:<partition>:kms:<region>:<account>:key/<key id>`, the key id a UUID or a multi-Region `mrk-` id. */
const KMS_KEY_ARN =
	/^arn:(aws[a-z-]*):kms:([a-z]{2}(?:-[a-z]+)+-\d+):(\d{12}):key\/((?:mrk-[0-9a-f]{32})|(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}))$/;

export const KMS_KEY_ARN_FORMAT =
	"arn:<partition>:kms:<region>:<account>:key/<key id>";

export type KmsKeyArn = {
	arn: string;
	partition: string;
	region: string;
	account: string;
	keyId: string;
};

/** The parts of a KMS key ARN, or `undefined` for anything else (an alias ARN, a key id, a hex key). */
export function parseKmsKeyArn(value: string): KmsKeyArn | undefined {
	const match = KMS_KEY_ARN.exec(value);
	if (!match) return undefined;
	const [, partition, region, account, keyId] = match as unknown as [
		string,
		string,
		string,
		string,
		string,
	];
	return { arn: value, partition, region, account, keyId };
}
