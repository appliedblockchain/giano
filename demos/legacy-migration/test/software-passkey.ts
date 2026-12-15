import { createHash, randomBytes } from "node:crypto";
import { P256 } from "ox";
import { bytesToHex, concat, type Hex, hexToBytes, toHex } from "viem";
import {
	base64UrlEncode,
	lowS,
	type PasskeyAssertion,
	type PasskeySign,
} from "../src/shared/webauthn";

const sha256 = (data: Uint8Array) =>
	new Uint8Array(createHash("sha256").update(data).digest());

/**
 * A P-256 key that answers WebAuthn assertions the way an authenticator does, for tests that run
 * without a browser. `userVerified: false` reproduces a presence-only authenticator.
 */
export function softwarePasskey(params: {
	rpId: string;
	origin: string;
	userVerified?: boolean;
}) {
	const privateKey = P256.randomPrivateKey();
	const publicKey = P256.getPublicKey({ privateKey });
	const flags = 0x01 | (params.userVerified === false ? 0 : 0x04);
	const sign: PasskeySign = async (
		challenge: Hex,
	): Promise<PasskeyAssertion> => {
		const authenticatorData = concat([
			bytesToHex(sha256(new TextEncoder().encode(params.rpId))),
			toHex(flags, { size: 1 }),
			"0x00000000",
		]);
		const clientDataJSON = JSON.stringify({
			type: "webauthn.get",
			challenge: base64UrlEncode(hexToBytes(challenge)),
			origin: params.origin,
			crossOrigin: false,
		});
		const signature = P256.sign({
			payload: concat([
				authenticatorData,
				bytesToHex(sha256(new TextEncoder().encode(clientDataJSON))),
			]),
			privateKey,
			hash: true,
		});
		return {
			authenticatorData,
			clientDataJSON,
			r: signature.r,
			s: lowS(signature.s),
		};
	};
	return {
		credentialId: base64UrlEncode(randomBytes(16)),
		x: toHex(publicKey.x, { size: 32 }),
		y: toHex(publicKey.y, { size: 32 }),
		sign,
	};
}
