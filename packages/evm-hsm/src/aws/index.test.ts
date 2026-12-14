import {
	GetPublicKeyCommand,
	type KMSClient,
	SignCommand,
} from "@aws-sdk/client-kms";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { hexToBytes } from "@noble/curves/utils.js";
import { verifyMessage as verifyViemMessage } from "viem";
import { describe, expect, it } from "vitest";
import { AwsKmsKeyProvider, createAwsKmsSigner } from "./index.js";
import { createAwsKmsViemAccount } from "./viem.js";

const privateKeyOne = `0x${"0".repeat(63)}1`;
const addressForKeyOne = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf";
const privateKeyOneBytes = hexToBytes(privateKeyOne.slice(2));
const pubKeyOne = secp256k1.getPublicKey(privateKeyOneBytes, false); // 65-byte SEC1 point

// Standard secp256k1 SPKI header (as AWS KMS emits), + 0x00 unused-bits + point.
const SPKI_PREFIX = Uint8Array.from(
	Buffer.from("3056301006072a8648ce3d020106052b8104000a034200", "hex"),
);
const spkiDer = Uint8Array.from(Buffer.concat([SPKI_PREFIX, pubKeyOne]));

/** Minimal DER-encode of an ECDSA signature (`SEQUENCE { INTEGER r, INTEGER s }`). */
function encodeDerSignature(rHex: string, sHex: string): Uint8Array {
	const encodeInt = (hex: string) => {
		let bytes = Buffer.from(hex.replace(/^0x/, ""), "hex");
		if (bytes[0] & 0x80) bytes = Buffer.concat([Buffer.from([0x00]), bytes]); // keep positive
		return Buffer.concat([Buffer.from([0x02, bytes.length]), bytes]);
	};
	const body = Buffer.concat([encodeInt(rHex), encodeInt(sHex)]);
	return Uint8Array.from(
		Buffer.concat([Buffer.from([0x30, body.length]), body]),
	);
}

/**
 * A fake KMS client that answers `GetPublicKey` with a canned SPKI and signs
 * the requested digest locally with `privateKeyOne`, so signatures produced
 * through it are real and verifiable — exactly what the round-trip asserts.
 */
function fakeKmsClient(
	overrides: { noPublicKey?: boolean; noSignature?: boolean } = {},
) {
	return {
		async send(command: unknown) {
			if (command instanceof GetPublicKeyCommand) {
				return overrides.noPublicKey ? {} : { PublicKey: spkiDer };
			}
			if (command instanceof SignCommand) {
				if (overrides.noSignature) return {};
				const digest = command.input.Message as Uint8Array;
				const sig = secp256k1.Signature.fromBytes(
					secp256k1.sign(digest, privateKeyOneBytes, { prehash: false }),
				);
				return {
					Signature: encodeDerSignature(
						sig.r.toString(16).padStart(64, "0"),
						sig.s.toString(16).padStart(64, "0"),
					),
				};
			}
			throw new Error(`unexpected command: ${String(command)}`);
		},
	} as unknown as KMSClient;
}

describe("AwsKmsKeyProvider", () => {
	it("parses the DER SPKI public key into the 65-byte point", async () => {
		const provider = new AwsKmsKeyProvider({
			keyId: "k",
			client: fakeKmsClient(),
		});
		const publicKey = await provider.getPublicKey();
		expect(Array.from(publicKey)).toEqual(Array.from(pubKeyOne));
	});

	it("throws when KMS returns no public key", async () => {
		const provider = new AwsKmsKeyProvider({
			keyId: "k",
			client: fakeKmsClient({ noPublicKey: true }),
		});
		await expect(provider.getPublicKey()).rejects.toThrow(/no public key/);
	});

	it("parses a DER signature into { r, s }", async () => {
		const provider = new AwsKmsKeyProvider({
			keyId: "k",
			client: fakeKmsClient(),
		});
		const { r, s } = await provider.sign(new Uint8Array(32).fill(7));
		expect(typeof r).toBe("bigint");
		expect(typeof s).toBe("bigint");
	});

	it("throws when KMS returns no signature", async () => {
		const provider = new AwsKmsKeyProvider({
			keyId: "k",
			client: fakeKmsClient({ noSignature: true }),
		});
		await expect(provider.sign(new Uint8Array(32))).rejects.toThrow(
			/no signature/,
		);
	});

	it("builds its own client from region/credentials without a network call", () => {
		const provider = new AwsKmsKeyProvider({
			keyId: "k",
			region: "us-east-1",
			credentials: { accessKeyId: "test", secretAccessKey: "test" },
			clientConfig: { maxAttempts: 1 },
		});
		expect(provider).toBeInstanceOf(AwsKmsKeyProvider);
	});
});

describe("AWS signer factories", () => {
	it("createAwsKmsSigner derives the expected address", async () => {
		const address = await createAwsKmsSigner({
			keyId: "k",
			client: fakeKmsClient(),
		}).getAddress();
		expect(address).toBe(addressForKeyOne);
	});

	it("createAwsKmsViemAccount signs a message viem recovers to the address", async () => {
		const account = await createAwsKmsViemAccount({
			keyId: "k",
			client: fakeKmsClient(),
		});
		expect(account.address).toBe(addressForKeyOne);
		const signature = await account.signMessage({ message: "gm" });
		await expect(
			verifyViemMessage({
				address: addressForKeyOne,
				message: "gm",
				signature,
			}),
		).resolves.toBe(true);
	});
});
