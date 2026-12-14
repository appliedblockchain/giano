import { secp256k1 } from "@noble/curves/secp256k1.js";
import { bytesToHex, hexToBytes } from "@noble/curves/utils.js";
import {
	type EcdsaSignature,
	type Hex,
	HsmSigner,
	type KeyProvider,
} from "../core/index.js";

export interface MockKeyProviderConfig {
	/**
	 * The secp256k1 private key to sign with, as a 0x-prefixed (or bare) hex
	 * string or a 32-byte array. If omitted, a cryptographically random key is
	 * generated — read it back via {@link MockKeyProvider.privateKeyHex}.
	 */
	privateKey?: Hex | string | Uint8Array;
}

function toPrivateKeyBytes(
	input?: MockKeyProviderConfig["privateKey"],
): Uint8Array {
	if (input === undefined) {
		return secp256k1.utils.randomSecretKey();
	}
	const bytes =
		typeof input === "string" ? hexToBytes(input.replace(/^0x/, "")) : input;
	if (bytes.length !== 32) {
		throw new Error(`mock private key must be 32 bytes, got ${bytes.length}`);
	}
	if (!secp256k1.utils.isValidSecretKey(bytes)) {
		throw new Error("mock private key is not a valid secp256k1 scalar");
	}
	return Uint8Array.from(bytes);
}

/**
 * A {@link KeyProvider} that holds the private key in memory and signs locally —
 * no HSM involved. The signatures it produces are real, valid secp256k1
 * signatures, so anything built on the core signer "just works".
 *
 * Intended for tests and local development. Do **not** use it with real funds:
 * the private key lives in your process memory.
 */
export class MockKeyProvider implements KeyProvider {
	/** The in-memory private key (exposed because this is a dev-only provider). */
	readonly privateKey: Uint8Array;

	constructor(config: MockKeyProviderConfig = {}) {
		this.privateKey = toPrivateKeyBytes(config.privateKey);
	}

	/** The private key as a 0x-prefixed hex string. */
	get privateKeyHex(): Hex {
		return `0x${bytesToHex(this.privateKey)}`;
	}

	async getPublicKey(): Promise<Uint8Array> {
		return secp256k1.getPublicKey(this.privateKey, false);
	}

	async sign(digest: Uint8Array): Promise<EcdsaSignature> {
		// The digest is already hashed: sign it as-is, as an HSM does.
		const signature = secp256k1.Signature.fromBytes(
			secp256k1.sign(digest, this.privateKey, { prehash: false }),
		);
		return { r: signature.r, s: signature.s };
	}
}

/**
 * Builds a client-agnostic {@link HsmSigner} that signs locally. Wrap it with
 * `@appliedblockchain/evm-hsm-ethers` / `-viem`, or use the `./ethers` and
 * `./viem` subpath factories.
 */
export function createMockSigner(config?: MockKeyProviderConfig): HsmSigner {
	return new HsmSigner(new MockKeyProvider(config));
}
