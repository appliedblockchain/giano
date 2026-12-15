export type Hex = `0x${string}`;

/**
 * A raw ECDSA signature over the secp256k1 curve, as returned by an HSM.
 * `s` may be in either the low or high half of the curve order; the core
 * signer normalizes it to low-S and derives the recovery bit.
 */
export interface EcdsaSignature {
	r: bigint;
	s: bigint;
}

/**
 * The minimal contract every cloud/HSM backend must implement. Everything
 * client-specific (ethers, viem) is layered on top of this interface, so a
 * new provider only needs to expose these two raw operations.
 */
export interface KeyProvider {
	/**
	 * Returns the SEC1 uncompressed public key point (65 bytes: `0x04 || X || Y`).
	 * Providers are responsible for converting their native encoding (DER SPKI,
	 * JWK coordinates, ...) into this canonical form. The `@appliedblockchain/evm-hsm-core`
	 * package ships helpers (`publicKeyFromDer`, `publicKeyFromCoordinates`) for this.
	 */
	getPublicKey(): Promise<Uint8Array>;

	/**
	 * Signs a 32-byte digest and returns the raw `{ r, s }` pair. The digest is
	 * already hashed — providers must sign it as-is (e.g. AWS KMS `MessageType: 'DIGEST'`).
	 */
	sign(digest: Uint8Array): Promise<EcdsaSignature>;
}

/**
 * A normalized Ethereum signature: low-S enforced, recovery bit computed.
 */
export interface Signature {
	r: Hex;
	s: Hex;
	/** 0 or 1 — the parity of the y coordinate of the recovered public key. */
	yParity: 0 | 1;
	/** Legacy recovery id (`27 + yParity`). */
	v: bigint;
}
