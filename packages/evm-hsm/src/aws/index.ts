import {
	GetPublicKeyCommand,
	KMSClient,
	type KMSClientConfig,
	SignCommand,
} from "@aws-sdk/client-kms";
import {
	type EcdsaSignature,
	HsmSigner,
	type KeyProvider,
	publicKeyFromDer,
	signatureFromDer,
} from "../core/index.js";

export interface AwsKmsKeyProviderConfig {
	/** The KMS key id, ARN, or alias of an `ECC_SECG_P256K1` signing key. */
	keyId: string;
	/** AWS region. Ignored if a pre-built `client` is supplied. */
	region?: string;
	/** Static credentials. Ignored if a pre-built `client` is supplied. */
	credentials?: {
		accessKeyId: string;
		secretAccessKey: string;
		sessionToken?: string;
	};
	/** Extra options forwarded to the `KMSClient` constructor. */
	clientConfig?: KMSClientConfig;
	/** A pre-configured `KMSClient`. Takes precedence over the options above. */
	client?: KMSClient;
}

/**
 * A {@link KeyProvider} backed by an AWS KMS asymmetric secp256k1 signing key.
 *
 * AWS KMS returns the public key as a DER `SubjectPublicKeyInfo` and signatures
 * as DER-encoded ECDSA; both are normalized here into the canonical forms the
 * core signer expects.
 */
export class AwsKmsKeyProvider implements KeyProvider {
	private readonly client: KMSClient;
	private readonly keyId: string;

	constructor(config: AwsKmsKeyProviderConfig) {
		this.keyId = config.keyId;
		this.client =
			config.client ??
			new KMSClient({
				...config.clientConfig,
				...(config.region ? { region: config.region } : {}),
				...(config.credentials ? { credentials: config.credentials } : {}),
			});
	}

	async getPublicKey(): Promise<Uint8Array> {
		const response = await this.client.send(
			new GetPublicKeyCommand({ KeyId: this.keyId }),
		);
		if (!response.PublicKey) {
			throw new Error(`AWS KMS returned no public key for key "${this.keyId}"`);
		}
		return publicKeyFromDer(response.PublicKey);
	}

	async sign(digest: Uint8Array): Promise<EcdsaSignature> {
		const response = await this.client.send(
			new SignCommand({
				KeyId: this.keyId,
				Message: digest,
				MessageType: "DIGEST",
				SigningAlgorithm: "ECDSA_SHA_256",
			}),
		);
		if (!response.Signature) {
			throw new Error(`AWS KMS returned no signature for key "${this.keyId}"`);
		}
		return signatureFromDer(response.Signature);
	}
}

/**
 * Builds a client-agnostic {@link HsmSigner} backed by AWS KMS. Wrap it with
 * `@appliedblockchain/evm-hsm-ethers` / `-viem`, or use the `./ethers` and
 * `./viem` subpath factories.
 */
export function createAwsKmsSigner(config: AwsKmsKeyProviderConfig): HsmSigner {
	return new HsmSigner(new AwsKmsKeyProvider(config));
}
