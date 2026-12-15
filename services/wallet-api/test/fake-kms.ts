import { type Hex, hexToBigInt, hexToBytes, toHex } from "viem";
import { privateKeyToAccount, sign } from "viem/accounts";
import type { KmsSignerAdapterOptions } from "../src/services/kms-signer-adapter.js";

/**
 * A fake AWS KMS client for tests. It holds a known key, answers `GetPublicKey` with a DER
 * SubjectPublicKeyInfo and `Sign` with a DER ECDSA signature, as AWS KMS does. Its options are read
 * at each call, so a test can make it fail, hang or recover while the code under test runs.
 */

export const KEY =
	"0x00000000000000000000000000000000000000000000000000000000000c0ffe" as Hex;
export const OTHER_KEY =
	"0x0000000000000000000000000000000000000000000000000000000000000bad" as Hex;
export const KEY_ARN =
	"arn:aws:kms:eu-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
export const SECP256K1_N =
	0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

// The secp256k1 SubjectPublicKeyInfo header KMS emits, ending with the 0x00 unused-bits byte; the point follows.
const SPKI_PREFIX = "3056301006072a8648ce3d020106052b8104000a034200";

function spki(privateKey: Hex): Uint8Array {
	const point = privateKeyToAccount(privateKey).publicKey.slice(2);
	return hexToBytes(`0x${SPKI_PREFIX}${point}`);
}

/** DER `SEQUENCE { INTEGER r, INTEGER s }`. */
function derSignature(r: bigint, s: bigint): Uint8Array {
	const int = (value: bigint) => {
		let bytes = hexToBytes(toHex(value));
		if ((bytes[0] ?? 0) & 0x80) bytes = Uint8Array.from([0, ...bytes]);
		return Uint8Array.from([0x02, bytes.length, ...bytes]);
	};
	const body = Uint8Array.from([...int(r), ...int(s)]);
	return Uint8Array.from([0x30, body.length, ...body]);
}

export type FakeKmsOptions = {
	/** The key: its public key is what `GetPublicKey` returns. Default {@link KEY}. */
	key?: Hex;
	/** The key `Sign` uses, when it is not `key`. */
	signWith?: Hex;
	/** Return the high-`s` twin of each signature (`n - s`), which KMS may do. */
	highS?: boolean;
	failGetPublicKey?: boolean;
	failSign?: boolean;
	/** Never answer this command. */
	hang?: "GetPublicKey" | "Sign";
};

export function fakeKms(options: FakeKmsOptions = {}) {
	const calls = { GetPublicKey: 0, Sign: 0 };
	const client = {
		async send(command: {
			constructor: { name: string };
			input: { Message?: Uint8Array };
		}) {
			const name = command.constructor.name.replace(/Command$/, "") as
				| "GetPublicKey"
				| "Sign";
			calls[name] += 1;
			if (options.hang === name) return new Promise(() => {});
			const key = options.key ?? KEY;
			if (name === "GetPublicKey") {
				if (options.failGetPublicKey) throw new Error("AccessDeniedException");
				return { PublicKey: spki(key) };
			}
			if (options.failSign) throw new Error("AccessDeniedException: kms:Sign");
			const digest = toHex(command.input.Message ?? new Uint8Array());
			const signature = await sign({
				hash: digest,
				privateKey: options.signWith ?? key,
			});
			const r = hexToBigInt(signature.r);
			let s = hexToBigInt(signature.s);
			if (options.highS) s = SECP256K1_N - s;
			return { Signature: derSignature(r, s) };
		},
	};
	return {
		calls,
		client: client as unknown as KmsSignerAdapterOptions["client"],
	};
}
