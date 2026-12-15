import {
	bytesToHex,
	encodeAbiParameters,
	type Hex,
	hexToBytes,
	stringToBytes,
} from "viem";

/**
 * The WebAuthn pieces a Giano wallet verifies on chain (webauthn-sol's `WebAuthnAuth`), and the
 * `SignatureWrapper` that names which owner signed. Shared by the browser, which signs with real
 * passkeys, and the tests, which sign with software keys.
 */

export type PasskeyAssertion = {
	authenticatorData: Hex;
	clientDataJSON: string;
	r: bigint;
	s: bigint;
};

export type PasskeyOwner = { x: Hex; y: Hex };

/** Signs a challenge (the user-operation hash) and returns the assertion's parts. */
export type PasskeySign = (challenge: Hex) => Promise<PasskeyAssertion>;

const P256_N =
	0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

/** webauthn-sol accepts only the low-s form of a P-256 signature. */
export const lowS = (s: bigint) => (s > P256_N / 2n ? P256_N - s : s);

/** Splits a DER-encoded ECDSA signature (what authenticators return) into r and s. */
export function parseDerSignature(der: Uint8Array): { r: bigint; s: bigint } {
	let offset = 2;
	if (der[1] & 0x80) offset += der[1] & 0x7f;
	const readInt = () => {
		if (der[offset] !== 0x02) throw new Error("malformed DER signature");
		const length = der[offset + 1];
		const value = der.slice(offset + 2, offset + 2 + length);
		offset += 2 + length;
		return BigInt(bytesToHex(value));
	};
	const r = readInt();
	const s = readInt();
	return { r, s: lowS(s) };
}

/** Reads the user-presence and user-verification flags from authenticator data (byte 32). */
export function authenticatorFlags(authenticatorData: Hex) {
	const flags = hexToBytes(authenticatorData)[32] ?? 0;
	return {
		userPresent: (flags & 0x01) !== 0,
		userVerified: (flags & 0x04) !== 0,
	};
}

/** ABI-encodes webauthn-sol's WebAuthnAuth struct for an assertion. */
export function encodeWebAuthnAuth(assertion: PasskeyAssertion): Hex {
	const clientData = assertion.clientDataJSON;
	const challengeIndex = clientData.indexOf('"challenge":');
	const typeIndex = clientData.indexOf('"type":');
	if (challengeIndex < 0 || typeIndex < 0)
		throw new Error("clientDataJSON lacks challenge or type");
	return encodeAbiParameters(
		[
			{
				type: "tuple",
				components: [
					{ name: "authenticatorData", type: "bytes" },
					{ name: "clientDataJSON", type: "string" },
					{ name: "challengeIndex", type: "uint256" },
					{ name: "typeIndex", type: "uint256" },
					{ name: "r", type: "uint256" },
					{ name: "s", type: "uint256" },
				],
			},
		],
		[
			{
				authenticatorData: assertion.authenticatorData,
				clientDataJSON: clientData,
				challengeIndex: BigInt(challengeIndex),
				typeIndex: BigInt(typeIndex),
				r: assertion.r,
				s: assertion.s,
			},
		],
	);
}

/** The owner bytes of a passkey owner: `abi.encode(x, y)`. */
export const ownerBytesOf = (owner: PasskeyOwner): Hex =>
	encodeAbiParameters(
		[{ type: "bytes32" }, { type: "bytes32" }],
		[owner.x, owner.y],
	);

/** Giano's `SignatureWrapper`: which owner signed, and the signature data. */
export const wrapSignature = (ownerBytes: Hex, signatureData: Hex): Hex =>
	encodeAbiParameters(
		[
			{
				type: "tuple",
				components: [
					{ name: "ownerBytes", type: "bytes" },
					{ name: "signatureData", type: "bytes" },
				],
			},
		],
		[{ ownerBytes, signatureData }],
	);

/** A well-formed assertion that cannot verify, for gas estimation. */
export const STUB_ASSERTION: PasskeyAssertion = {
	authenticatorData: `0x${"49960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d9763"}0500000000`,
	clientDataJSON: `{"type":"webauthn.get","challenge":"${"A".repeat(43)}","origin":"http://localhost","crossOrigin":false}`,
	r: 1n,
	s: 1n,
};

export const base64UrlEncode = (bytes: Uint8Array) =>
	btoa(String.fromCharCode(...bytes))
		.replace(/\+/g, "-")
		.replace(/\//g, "_")
		.replace(/=+$/, "");

export const base64UrlDecode = (value: string) => {
	const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
	const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
	return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
};

/** The challenge string a WebAuthn client puts in clientDataJSON for a hash. */
export const challengeOf = (hash: Hex) => base64UrlEncode(hexToBytes(hash));

export const utf8 = (value: string) => stringToBytes(value);
