import {
	normalizeS,
	publicKeyToAddress,
	recoverParity,
	toHex32,
} from "./crypto.js";
import type { Hex, KeyProvider, Signature } from "./types.js";

/**
 * Client-agnostic signer. Turns the raw operations of a {@link KeyProvider}
 * (fetch public key, sign digest) into Ethereum-ready primitives: a checksummed
 * address and a normalized, recoverable {@link Signature}.
 *
 * This is the lowest-level building block — it has no dependency on ethers or
 * viem. The adapter packages wrap an instance of this class.
 */
export class HsmSigner {
	private readonly provider: KeyProvider;
	private publicKeyCache?: Uint8Array;
	private addressCache?: Hex;

	constructor(provider: KeyProvider) {
		this.provider = provider;
	}

	/** The 65-byte SEC1 uncompressed public key point (cached after first fetch). */
	async getPublicKey(): Promise<Uint8Array> {
		if (!this.publicKeyCache) {
			this.publicKeyCache = await this.provider.getPublicKey();
		}
		return this.publicKeyCache;
	}

	/** The checksummed Ethereum address for this key (cached after first fetch). */
	async getAddress(): Promise<Hex> {
		if (!this.addressCache) {
			this.addressCache = publicKeyToAddress(await this.getPublicKey());
		}
		return this.addressCache;
	}

	/**
	 * Signs a pre-hashed 32-byte digest, returning a normalized signature with
	 * low-S enforced and the recovery bit resolved against this key.
	 */
	async sign(digest: Uint8Array): Promise<Signature> {
		if (digest.length !== 32) {
			throw new Error(`digest must be 32 bytes, got ${digest.length}`);
		}

		const { r, s: rawS } = await this.provider.sign(digest);
		const s = normalizeS(rawS);
		const yParity = recoverParity(r, s, digest, await this.getPublicKey());

		return {
			r: toHex32(r),
			s: toHex32(s),
			yParity,
			v: BigInt(27 + yParity),
		};
	}
}
