import { secp256k1 } from "@noble/curves/secp256k1.js";
import { numberToBytesBE } from "@noble/curves/utils.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { describe, expect, it } from "vitest";
import {
	publicKeyFromCoordinates,
	publicKeyToAddress,
	recoverParity,
	signatureFromCompact,
	toChecksumAddress,
} from "./crypto.js";
import { HsmSigner } from "./signer.js";
import type { EcdsaSignature, KeyProvider } from "./types.js";

/** Signs a 32-byte digest as-is (no prehash), returning the parsed `{ r, s }` signature. */
const signDigest = (digest: Uint8Array, privateKey: Uint8Array) =>
	secp256k1.Signature.fromBytes(
		secp256k1.sign(digest, privateKey, { prehash: false }),
	);

/** In-memory {@link KeyProvider} backed by a local private key, for testing. */
class LocalKeyProvider implements KeyProvider {
	private readonly privateKey: Uint8Array;

	constructor(privateKey: Uint8Array) {
		this.privateKey = privateKey;
	}

	async getPublicKey(): Promise<Uint8Array> {
		return secp256k1.getPublicKey(this.privateKey, false);
	}

	async sign(digest: Uint8Array): Promise<EcdsaSignature> {
		const sig = signDigest(digest, this.privateKey);
		// Return the raw, possibly-high-S signature to exercise normalization.
		return { r: sig.r, s: sig.s };
	}
}

const privateKeyOne = numberToBytesBE(1n, 32);
// Well-known address for private key 0x0000...0001.
const addressForKeyOne = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf";

describe("HsmSigner", () => {
	it("derives the correct checksummed address for a known key", async () => {
		const signer = new HsmSigner(new LocalKeyProvider(privateKeyOne));
		await expect(signer.getAddress()).resolves.toBe(addressForKeyOne);
	});

	it("produces a low-S signature that recovers to the signer address", async () => {
		const signer = new HsmSigner(new LocalKeyProvider(privateKeyOne));
		const digest = keccak_256(new TextEncoder().encode("hello evm-hsm"));

		const sig = await signer.sign(digest);

		// Low-S: s must be in the lower half of the curve order.
		const halfOrder = secp256k1.Point.Fn.ORDER >> 1n;
		expect(BigInt(sig.s) <= halfOrder).toBe(true);

		// The signature must recover to the signer's public key / address.
		const recovered = new secp256k1.Signature(BigInt(sig.r), BigInt(sig.s))
			.addRecoveryBit(sig.yParity)
			.recoverPublicKey(digest)
			.toBytes(false);
		expect(publicKeyToAddress(recovered)).toBe(addressForKeyOne);
		expect(sig.v).toBe(BigInt(27 + sig.yParity));
	});

	it("caches the public key and address across calls", async () => {
		let calls = 0;
		const provider: KeyProvider = {
			async getPublicKey() {
				calls += 1;
				return secp256k1.getPublicKey(privateKeyOne, false);
			},
			async sign() {
				throw new Error("not needed");
			},
		};
		const signer = new HsmSigner(provider);
		await signer.getAddress();
		await signer.getAddress();
		await signer.getPublicKey();
		expect(calls).toBe(1);
	});
});

describe("encoding helpers", () => {
	it("reconstructs a public key from affine coordinates", () => {
		const point = secp256k1.getPublicKey(privateKeyOne, false);
		const x = point.subarray(1, 33);
		const y = point.subarray(33, 65);
		expect(Array.from(publicKeyFromCoordinates(x, y))).toEqual(
			Array.from(point),
		);
	});

	it("parses a compact signature and recovers the correct parity", () => {
		const digest = keccak_256(new TextEncoder().encode("compact"));
		const sig = signDigest(digest, privateKeyOne);
		const compact = new Uint8Array(64);
		compact.set(numberToBytesBE(sig.r, 32), 0);
		compact.set(numberToBytesBE(sig.s, 32), 32);

		const parsed = signatureFromCompact(compact);
		expect(parsed.r).toBe(sig.r);

		const pub = secp256k1.getPublicKey(privateKeyOne, false);
		const parity = recoverParity(parsed.r, parsed.s, digest, pub);
		expect(parity === 0 || parity === 1).toBe(true);
	});

	it("applies EIP-55 checksum casing", () => {
		expect(toChecksumAddress(addressForKeyOne.toLowerCase())).toBe(
			addressForKeyOne,
		);
	});
});
