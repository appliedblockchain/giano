import { bytesToHex, type Hex, hexToBytes } from "viem";
import {
	base64UrlDecode,
	base64UrlEncode,
	type PasskeyAssertion,
	type PasskeySign,
	parseDerSignature,
} from "../shared/webauthn";

/**
 * The embedded first-generation wallet's passkeys: created and used on this app's own origin (RP ID
 * = this hostname), as first-generation Giano did. They are not Giano wallet-origin passkeys.
 */

export type CreatedPasskey = {
	credentialId: string;
	x: Hex;
	y: Hex;
	userVerified: boolean;
};

const rpId = () => location.hostname;

export async function createPasskey(params: {
	userName: string;
	/** "preferred" as first-generation Giano asked; "discouraged" to see the user-verification risk. */
	userVerification: UserVerificationRequirement;
}): Promise<CreatedPasskey> {
	const credential = (await navigator.credentials.create({
		publicKey: {
			rp: { id: rpId(), name: "Escrow Market" },
			user: {
				id: crypto.getRandomValues(new Uint8Array(16)),
				name: params.userName,
				displayName: params.userName,
			},
			challenge: crypto.getRandomValues(new Uint8Array(32)),
			pubKeyCredParams: [{ type: "public-key", alg: -7 }],
			authenticatorSelection: {
				residentKey: "required",
				userVerification: params.userVerification,
			},
		},
	})) as PublicKeyCredential | null;
	if (!credential) throw new Error("no passkey was created");
	const response = credential.response as AuthenticatorAttestationResponse;
	const spki = new Uint8Array(response.getPublicKey() as ArrayBuffer);
	// An uncompressed P-256 point is the last 65 bytes of the SPKI: 0x04 ‖ x ‖ y.
	const point = spki.slice(spki.length - 64);
	const authData = new Uint8Array(response.getAuthenticatorData());
	return {
		credentialId: base64UrlEncode(new Uint8Array(credential.rawId)),
		x: bytesToHex(point.slice(0, 32)),
		y: bytesToHex(point.slice(32)),
		userVerified: ((authData[32] ?? 0) & 0x04) !== 0,
	};
}

/** Asks the browser for any passkey of this origin and returns which one the user chose. */
export async function discoverPasskey(): Promise<string> {
	const credential = (await navigator.credentials.get({
		publicKey: {
			rpId: rpId(),
			challenge: crypto.getRandomValues(new Uint8Array(32)),
			userVerification: "preferred",
		},
	})) as PublicKeyCredential | null;
	if (!credential) throw new Error("no passkey was chosen");
	return base64UrlEncode(new Uint8Array(credential.rawId));
}

/** Signs a challenge with one known passkey of this origin. */
export function browserSigner(params: {
	credentialId: string;
	userVerification: UserVerificationRequirement;
}): PasskeySign {
	return async (challenge: Hex): Promise<PasskeyAssertion> => {
		const credential = (await navigator.credentials.get({
			publicKey: {
				rpId: rpId(),
				challenge: new Uint8Array(hexToBytes(challenge)),
				allowCredentials: [
					{
						type: "public-key",
						id: new Uint8Array(base64UrlDecode(params.credentialId)),
					},
				],
				userVerification: params.userVerification,
			},
		})) as PublicKeyCredential | null;
		if (!credential) throw new Error("the passkey prompt was dismissed");
		const response = credential.response as AuthenticatorAssertionResponse;
		const { r, s } = parseDerSignature(new Uint8Array(response.signature));
		return {
			authenticatorData: bytesToHex(new Uint8Array(response.authenticatorData)),
			clientDataJSON: new TextDecoder().decode(response.clientDataJSON),
			r,
			s,
		};
	};
}
