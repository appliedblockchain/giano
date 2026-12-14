import { secp256k1 } from "@noble/curves/secp256k1.js";
import {
	bytesToHex,
	bytesToNumberBE,
	concatBytes,
	equalBytes,
	numberToBytesBE,
} from "@noble/curves/utils.js";
import { keccak_256 } from "@noble/hashes/sha3.js";

import { readTlv } from "./der.js";
import type { EcdsaSignature, Hex } from "./types.js";

const CURVE_ORDER = secp256k1.Point.Fn.ORDER;
const HALF_CURVE_ORDER = CURVE_ORDER >> 1n;

/** Left-pad (or validate) a big-endian coordinate to exactly 32 bytes. */
function to32Bytes(bytes: Uint8Array): Uint8Array {
	if (bytes.length === 32) return bytes;
	if (bytes.length > 32) {
		// Strip a leading zero sign byte if present (common in DER integers).
		const trimmed = bytes.subarray(bytes.length - 32);
		if (bytes.subarray(0, bytes.length - 32).some((b) => b !== 0)) {
			throw new Error("coordinate exceeds 32 bytes");
		}
		return trimmed;
	}
	const padded = new Uint8Array(32);
	padded.set(bytes, 32 - bytes.length);
	return padded;
}

/** Encode a curve scalar as a 0x-prefixed, 32-byte-padded hex string. */
export function toHex32(value: bigint): Hex {
	return `0x${bytesToHex(numberToBytesBE(value, 32))}`;
}

/**
 * Applies the EIP-55 mixed-case checksum to a (possibly unprefixed) hex address.
 */
export function toChecksumAddress(address: string): Hex {
	const lower = address.toLowerCase().replace(/^0x/, "");
	const hash = bytesToHex(keccak_256(new TextEncoder().encode(lower)));
	let out = "0x";
	for (let i = 0; i < lower.length; i += 1) {
		out +=
			Number.parseInt(hash[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
	}
	return out as Hex;
}

/**
 * Derives the checksummed Ethereum address from a public key. Accepts either the
 * 65-byte SEC1 uncompressed form (`0x04 || X || Y`) or the 64-byte `X || Y` form.
 */
export function publicKeyToAddress(publicKey: Uint8Array): Hex {
	const xy = publicKey.length === 65 ? publicKey.subarray(1) : publicKey;
	if (xy.length !== 64) {
		throw new Error(`unexpected public key length: ${publicKey.length}`);
	}
	const hash = keccak_256(xy);
	return toChecksumAddress(bytesToHex(hash.subarray(hash.length - 20)));
}

/**
 * Parses a DER-encoded `SubjectPublicKeyInfo` (as returned by AWS KMS
 * `GetPublicKey`) into the 65-byte SEC1 uncompressed point.
 */
export function publicKeyFromDer(der: Uint8Array): Uint8Array {
	const outer = readTlv(der, 0); // SEQUENCE
	const algorithm = readTlv(der, outer.valueStart); // AlgorithmIdentifier SEQUENCE
	const bitString = readTlv(der, algorithm.end); // BIT STRING (0x03)
	if (bitString.tag !== 0x03) {
		throw new Error("malformed SubjectPublicKeyInfo: expected BIT STRING");
	}
	// First content byte of a BIT STRING is the count of unused bits (0 here).
	const start =
		der[bitString.valueStart] === 0x00
			? bitString.valueStart + 1
			: bitString.valueStart;
	const point = der.subarray(start, bitString.end);
	// Validates the point lies on the curve; throws otherwise.
	secp256k1.Point.fromBytes(point);
	return Uint8Array.from(point);
}

/**
 * Builds the 65-byte SEC1 uncompressed point from raw affine coordinates, as
 * exposed by Azure Key Vault JWKs.
 */
export function publicKeyFromCoordinates(
	x: Uint8Array,
	y: Uint8Array,
): Uint8Array {
	const point = concatBytes(Uint8Array.of(0x04), to32Bytes(x), to32Bytes(y));
	secp256k1.Point.fromBytes(point);
	return point;
}

/**
 * Parses a DER-encoded ECDSA signature (as returned by AWS KMS `Sign`) into
 * raw `{ r, s }`.
 */
export function signatureFromDer(der: Uint8Array): EcdsaSignature {
	const sig = secp256k1.Signature.fromBytes(der, "der");
	return { r: sig.r, s: sig.s };
}

/**
 * Parses a raw 64-byte `r || s` compact signature (as returned by Azure Key
 * Vault `sign`) into `{ r, s }`.
 */
export function signatureFromCompact(bytes: Uint8Array): EcdsaSignature {
	if (bytes.length !== 64) {
		throw new Error(
			`expected a 64-byte compact signature, got ${bytes.length}`,
		);
	}
	return {
		r: bytesToNumberBE(bytes.subarray(0, 32)),
		s: bytesToNumberBE(bytes.subarray(32, 64)),
	};
}

/**
 * Enforces the low-S rule (EIP-2 / signature malleability) by flipping any
 * high-S value into the lower half of the curve order.
 */
export function normalizeS(s: bigint): bigint {
	return s > HALF_CURVE_ORDER ? CURVE_ORDER - s : s;
}

/**
 * Recovers the y-parity bit (0 or 1) for a signature by trial-recovery against
 * the known public key.
 */
export function recoverParity(
	r: bigint,
	s: bigint,
	digest: Uint8Array,
	expectedPublicKey: Uint8Array,
): 0 | 1 {
	const expected =
		expectedPublicKey.length === 65
			? expectedPublicKey
			: concatBytes(Uint8Array.of(0x04), expectedPublicKey);

	for (const recovery of [0, 1] as const) {
		try {
			const recovered = new secp256k1.Signature(r, s)
				.addRecoveryBit(recovery)
				.recoverPublicKey(digest)
				.toBytes(false);
			if (equalBytes(recovered, expected)) return recovery;
		} catch {
			// Try the other recovery bit.
		}
	}
	throw new Error("unable to determine signature recovery bit");
}
