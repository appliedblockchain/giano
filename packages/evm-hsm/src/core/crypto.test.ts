import { secp256k1 } from "@noble/curves/secp256k1.js";
import {
	bytesToHex,
	concatBytes,
	numberToBytesBE,
} from "@noble/curves/utils.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { describe, expect, it } from "vitest";

import {
	normalizeS,
	publicKeyFromCoordinates,
	publicKeyFromDer,
	publicKeyToAddress,
	recoverParity,
	signatureFromCompact,
	signatureFromDer,
	toChecksumAddress,
	toHex32,
} from "./crypto.js";

/** Signs a 32-byte digest as-is (no prehash), returning the parsed `{ r, s }` signature. */
const signDigest = (digest: Uint8Array, privateKey: Uint8Array) =>
	secp256k1.Signature.fromBytes(
		secp256k1.sign(digest, privateKey, { prehash: false }),
	);

const privateKeyOne = numberToBytesBE(1n, 32);
const privateKeyTwo = numberToBytesBE(2n, 32);
const addressForKeyOne = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf";
const pubKeyOne = secp256k1.getPublicKey(privateKeyOne, false); // 65-byte SEC1 point

// Standard DER SubjectPublicKeyInfo header for a secp256k1 EC public key,
// as emitted by AWS KMS. Followed by 0x00 (unused bits) then the 65-byte point.
const SPKI_PREFIX = Uint8Array.from(
	Buffer.from("3056301006072a8648ce3d020106052b8104000a034200", "hex"),
);

describe("publicKeyFromDer", () => {
	it("parses a valid SPKI into the 65-byte SEC1 point", () => {
		const der = concatBytes(SPKI_PREFIX, pubKeyOne);
		expect(Array.from(publicKeyFromDer(der))).toEqual(Array.from(pubKeyOne));
	});

	it("handles a BIT STRING without a leading unused-bits byte", () => {
		// Craft a minimal SPKI where the BIT STRING content is the point directly
		// (no 0x00 unused-bits byte), exercising the non-0x00 branch.
		const algorithm = Uint8Array.from(
			Buffer.from("301006072a8648ce3d020106052b8104000a", "hex"),
		);
		const bitString = concatBytes(
			Uint8Array.of(0x03, pubKeyOne.length),
			pubKeyOne,
		);
		const body = concatBytes(algorithm, bitString);
		const der = concatBytes(Uint8Array.of(0x30, body.length), body);
		expect(Array.from(publicKeyFromDer(der))).toEqual(Array.from(pubKeyOne));
	});

	it("throws when the third element is not a BIT STRING", () => {
		const der = concatBytes(SPKI_PREFIX, pubKeyOne);
		der[20] = 0x04; // flip the BIT STRING tag (0x03) to something else
		expect(() => publicKeyFromDer(der)).toThrow(/expected BIT STRING/);
	});
});

describe("signatureFromDer", () => {
	it("parses a DER ECDSA signature into { r, s }", () => {
		const digest = keccak_256(new TextEncoder().encode("der sig"));
		const sig = signDigest(digest, privateKeyOne);
		const parsed = signatureFromDer(sig.toBytes("der"));
		expect(parsed.r).toBe(sig.r);
		expect(parsed.s).toBe(sig.s);
	});
});

describe("signatureFromCompact", () => {
	it("parses a 64-byte compact signature", () => {
		const digest = keccak_256(new TextEncoder().encode("compact"));
		const sig = signDigest(digest, privateKeyOne);
		const compact = concatBytes(
			numberToBytesBE(sig.r, 32),
			numberToBytesBE(sig.s, 32),
		);
		const parsed = signatureFromCompact(compact);
		expect(parsed.r).toBe(sig.r);
		expect(parsed.s).toBe(sig.s);
	});

	it("throws on a wrong-length input", () => {
		expect(() => signatureFromCompact(new Uint8Array(63))).toThrow(/64-byte/);
	});
});

describe("publicKeyFromCoordinates", () => {
	const x = pubKeyOne.subarray(1, 33);
	const y = pubKeyOne.subarray(33, 65);

	it("reconstructs the point from 32-byte coordinates", () => {
		expect(Array.from(publicKeyFromCoordinates(x, y))).toEqual(
			Array.from(pubKeyOne),
		);
	});

	it("trims a leading zero sign byte from an oversized coordinate", () => {
		const paddedX = concatBytes(Uint8Array.of(0x00), x); // 33 bytes
		expect(Array.from(publicKeyFromCoordinates(paddedX, y))).toEqual(
			Array.from(pubKeyOne),
		);
	});

	it("throws when an oversized coordinate has non-zero high bytes", () => {
		const tooBig = concatBytes(Uint8Array.of(0x01), x); // 33 bytes, non-zero leader
		expect(() => publicKeyFromCoordinates(tooBig, y)).toThrow(
			/exceeds 32 bytes/,
		);
	});

	it("left-pads a short coordinate to 32 bytes", () => {
		// Find a key whose public-key X coordinate begins with a zero byte so the
		// stripped-and-repadded value round-trips through to32Bytes' padding branch.
		let point: Uint8Array | undefined;
		for (let d = 1n; d < 2000n; d += 1n) {
			const candidate = secp256k1.getPublicKey(numberToBytesBE(d, 32), false);
			if (candidate[1] === 0x00) {
				point = candidate;
				break;
			}
		}
		expect(point).toBeDefined();
		// Giano's Biome forbids `point!`: the guard replaces the upstream non-null assertions.
		if (!point) throw new Error("no key with a leading zero byte in X");
		const px = point.subarray(1, 33);
		const py = point.subarray(33, 65);
		// Strip the leading zero(s) so the input is shorter than 32 bytes.
		let start = 0;
		while (px[start] === 0x00) start += 1;
		const shortX = px.subarray(start);
		expect(shortX.length).toBeLessThan(32);
		expect(Array.from(publicKeyFromCoordinates(shortX, py))).toEqual(
			Array.from(point),
		);
	});
});

describe("publicKeyToAddress", () => {
	it("derives the address from a 65-byte SEC1 point", () => {
		expect(publicKeyToAddress(pubKeyOne)).toBe(addressForKeyOne);
	});

	it("derives the address from a 64-byte X||Y point", () => {
		expect(publicKeyToAddress(pubKeyOne.subarray(1))).toBe(addressForKeyOne);
	});

	it("throws on an unexpected public key length", () => {
		expect(() => publicKeyToAddress(new Uint8Array(33))).toThrow(
			/unexpected public key length/,
		);
	});
});

describe("normalizeS", () => {
	const n = secp256k1.Point.Fn.ORDER;

	it("flips a high-S value into the lower half of the curve order", () => {
		const lowS = n / 2n - 5n;
		const highS = n - lowS;
		expect(normalizeS(highS)).toBe(lowS);
	});

	it("leaves a low-S value unchanged", () => {
		const lowS = 42n;
		expect(normalizeS(lowS)).toBe(lowS);
	});
});

describe("recoverParity", () => {
	const digest = keccak_256(new TextEncoder().encode("parity"));
	const sig = signDigest(digest, privateKeyOne);

	it("recovers the parity against a 65-byte expected key", () => {
		const parity = recoverParity(sig.r, sig.s, digest, pubKeyOne);
		expect(parity === 0 || parity === 1).toBe(true);
	});

	it("recovers the parity against a 64-byte expected key", () => {
		const parity = recoverParity(sig.r, sig.s, digest, pubKeyOne.subarray(1));
		expect(parity === 0 || parity === 1).toBe(true);
	});

	it("throws when the signature cannot recover to the expected key", () => {
		const otherKey = secp256k1.getPublicKey(privateKeyTwo, false);
		expect(() => recoverParity(sig.r, sig.s, digest, otherKey)).toThrow(
			/recovery bit/,
		);
	});
});

describe("hex helpers", () => {
	it("encodes a scalar as 32-byte-padded hex", () => {
		expect(toHex32(1n)).toBe(`0x${"0".repeat(63)}1`);
	});

	it("applies EIP-55 checksum casing", () => {
		expect(toChecksumAddress(addressForKeyOne.toLowerCase())).toBe(
			addressForKeyOne,
		);
		expect(bytesToHex(pubKeyOne).length).toBe(130); // sanity: 65 bytes hex
	});
});
