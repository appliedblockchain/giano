import {
	type Hex,
	hexToBigInt,
	hexToBytes,
	keccak256,
	recoverAddress,
	size,
	slice,
	stringToHex,
	toHex,
} from "viem";
import { privateKeyToAccount, sign } from "viem/accounts";
import { describe, expect, it } from "vitest";
import { buildApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import { createDb } from "../src/db/index.js";
import { parseKmsKeyArn } from "../src/services/kms-key-arn.js";
import {
	createKmsSignerAdapter,
	KMS_PROBE_DIGEST,
	type KmsSignerAdapterOptions,
	sponsorshipSignerAdapterFor,
} from "../src/services/kms-signer-adapter.js";
import { tenantIdToBytes16 } from "../src/services/paymaster-contract.js";
import { packUints } from "../src/services/sponsorship-service.js";
import {
	type AuthorisationPayload,
	createHsmSponsorshipSigner,
	createLocalSponsorshipSigner,
} from "../src/services/sponsorship-signer.js";

/**
 * The KMS adapter against a fake KMS client that holds a known key, answers `GetPublicKey` with a DER
 * SubjectPublicKeyInfo and `Sign` with a DER ECDSA signature, as AWS KMS does.
 */

const KEY =
	"0x00000000000000000000000000000000000000000000000000000000000c0ffe" as Hex;
const OTHER_KEY =
	"0x0000000000000000000000000000000000000000000000000000000000000bad" as Hex;
const ACCOUNT = privateKeyToAccount(KEY);
const KEY_ARN =
	"arn:aws:kms:eu-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
const SECP256K1_N =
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

type FakeKmsOptions = {
	/** The key `Sign` uses; the public key is always KEY's. */
	signWith?: Hex;
	/** Return the high-`s` twin of each signature (`n - s`), which KMS may do. */
	highS?: boolean;
	failGetPublicKey?: boolean;
	failSign?: boolean;
	/** Never answer this command. */
	hang?: "GetPublicKey" | "Sign";
};

function fakeKms(options: FakeKmsOptions = {}) {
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
			if (name === "GetPublicKey") {
				if (options.failGetPublicKey) throw new Error("AccessDeniedException");
				return { PublicKey: spki(KEY) };
			}
			if (options.failSign) throw new Error("AccessDeniedException: kms:Sign");
			const digest = toHex(command.input.Message ?? new Uint8Array());
			const signature = await sign({
				hash: digest,
				privateKey: options.signWith ?? KEY,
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

const DIGEST = keccak256(stringToHex("a sponsorship authorisation"));

describe("KMS key ARN", () => {
	it("accepts a key ARN and reads its region", () => {
		expect(parseKmsKeyArn(KEY_ARN)).toMatchObject({
			partition: "aws",
			region: "eu-west-2",
			account: "111122223333",
			keyId: "1234abcd-12ab-34cd-56ef-1234567890ab",
		});
		expect(
			parseKmsKeyArn(
				"arn:aws:kms:us-east-1:111122223333:key/mrk-1234abcd12ab34cd56ef1234567890ab",
			)?.region,
		).toBe("us-east-1");
	});

	it("refuses an alias ARN, a bare key id, a hex key and a plain string", () => {
		for (const value of [
			"arn:aws:kms:eu-west-2:111122223333:alias/giano-sponsorship-signer",
			"1234abcd-12ab-34cd-56ef-1234567890ab",
			KEY,
			"kms-key",
			`${KEY_ARN} `,
		]) {
			expect(parseKmsKeyArn(value)).toBeUndefined();
		}
	});
});

describe("the KMS signer adapter", () => {
	it("refuses a key reference that is not a key ARN", () => {
		expect(() =>
			createKmsSignerAdapter({
				keyRef: "arn:aws:kms:eu-west-2:111122223333:alias/signer",
			}),
		).toThrow(/key ARN/);
	});

	it("uses the key ARN as its key id and makes no call when built", () => {
		const kms = fakeKms();
		const adapter = createKmsSignerAdapter({
			keyRef: KEY_ARN,
			client: kms.client,
		});
		expect(adapter.keyId).toBe(KEY_ARN);
		expect(kms.calls).toEqual({ GetPublicKey: 0, Sign: 0 });
	});

	it("reports the key's address, read once", async () => {
		const kms = fakeKms();
		const adapter = createKmsSignerAdapter({
			keyRef: KEY_ARN,
			client: kms.client,
		});
		await expect(adapter.getAddress()).resolves.toBe(ACCOUNT.address);
		await expect(adapter.getAddress()).resolves.toBe(ACCOUNT.address);
		expect(kms.calls.GetPublicKey).toBe(1);
	});

	it("returns a 65-byte r ‖ s ‖ v signature that recovers to the address, with a low s", async () => {
		for (const highS of [false, true]) {
			const adapter = createKmsSignerAdapter({
				keyRef: KEY_ARN,
				client: fakeKms({ highS }).client,
			});
			const signature = await adapter.signDigest(DIGEST);
			expect(size(signature)).toBe(65);
			expect(hexToBigInt(slice(signature, 32, 64))).toBeLessThanOrEqual(
				SECP256K1_N / 2n,
			);
			expect([27, 28]).toContain(Number(hexToBigInt(slice(signature, 64))));
			await expect(recoverAddress({ hash: DIGEST, signature })).resolves.toBe(
				ACCOUNT.address,
			);
			// The same signature an in-process key gives (RFC 6979 is deterministic).
			expect(signature).toBe(await ACCOUNT.sign({ hash: DIGEST }));
		}
	});

	describe("ping, the signing probe", () => {
		it("signs the probe digest, which is not an EIP-712 digest", async () => {
			const kms = fakeKms();
			const adapter = createKmsSignerAdapter({
				keyRef: KEY_ARN,
				client: kms.client,
			});
			await expect(adapter.ping?.()).resolves.toBeUndefined();
			expect(kms.calls.Sign).toBe(1);
			expect(KMS_PROBE_DIGEST).toBe(
				keccak256(stringToHex("giano kms signing probe")),
			);
		});

		it("fails when KMS fails", async () => {
			const adapter = createKmsSignerAdapter({
				keyRef: KEY_ARN,
				client: fakeKms({ failGetPublicKey: true }).client,
			});
			await expect(adapter.ping?.()).rejects.toThrow(/AccessDenied/);
		});

		it("fails when GetPublicKey succeeds but Sign is refused", async () => {
			const adapter = createKmsSignerAdapter({
				keyRef: KEY_ARN,
				client: fakeKms({ failSign: true }).client,
			});
			await expect(adapter.getAddress()).resolves.toBe(ACCOUNT.address);
			await expect(adapter.ping?.()).rejects.toThrow(/kms:Sign/);
		});

		it("fails when the signature does not recover to the key's address", async () => {
			const adapter = createKmsSignerAdapter({
				keyRef: KEY_ARN,
				client: fakeKms({ signWith: OTHER_KEY }).client,
			});
			// HsmSigner finds no recovery bit for a signature from another key.
			await expect(adapter.ping?.()).rejects.toThrow();
		});

		it("reaches KMS at most once in 5 seconds, and again after", async () => {
			const kms = fakeKms();
			let now = 1_000_000;
			const adapter = createKmsSignerAdapter({
				keyRef: KEY_ARN,
				client: kms.client,
				now: () => now,
			});
			await adapter.ping?.();
			await adapter.ping?.();
			now += 4_999;
			await adapter.ping?.();
			expect(kms.calls.Sign).toBe(1);
			now += 1;
			await adapter.ping?.();
			expect(kms.calls.Sign).toBe(2);
		});

		it("keeps a failure for 5 seconds too, then tries again", async () => {
			const options: FakeKmsOptions = { failSign: true };
			const kms = fakeKms(options);
			let now = 1_000_000;
			const adapter = createKmsSignerAdapter({
				keyRef: KEY_ARN,
				client: kms.client,
				now: () => now,
			});
			await expect(adapter.ping?.()).rejects.toThrow();
			options.failSign = false;
			await expect(adapter.ping?.()).rejects.toThrow();
			now += 5_000;
			await expect(adapter.ping?.()).resolves.toBeUndefined();
		});
	});

	describe("the deadline on every KMS call", () => {
		it("fails signDigest at the deadline when Sign never answers", async () => {
			const adapter = createKmsSignerAdapter({
				keyRef: KEY_ARN,
				client: fakeKms({ hang: "Sign" }).client,
				deadlineMs: 50,
			});
			await adapter.getAddress();
			const started = Date.now();
			await expect(adapter.signDigest(DIGEST)).rejects.toThrow(
				/did not answer within 50 ms/,
			);
			expect(Date.now() - started).toBeLessThan(1_000);
		});

		it("fails getAddress and ping at the deadline when GetPublicKey never answers", async () => {
			const adapter = createKmsSignerAdapter({
				keyRef: KEY_ARN,
				client: fakeKms({ hang: "GetPublicKey" }).client,
				deadlineMs: 50,
			});
			await expect(adapter.getAddress()).rejects.toThrow(/GetPublicKey/);
			await expect(adapter.ping?.()).rejects.toThrow(/did not answer/);
		});

		it("fails ping at the deadline when Sign never answers", async () => {
			const adapter = createKmsSignerAdapter({
				keyRef: KEY_ARN,
				client: fakeKms({ hang: "Sign" }).client,
				deadlineMs: 50,
			});
			await expect(adapter.ping?.()).rejects.toThrow(/Sign .* did not answer/);
		});
	});
});

describe("the HSM sponsorship signer over the KMS adapter", () => {
	const payload: AuthorisationPayload = {
		chainId: 84532,
		paymaster: "0x15a2075f2407427C5dd0BDe9d1966c48BD70E2f2",
		sender: "0x1111111111111111111111111111111111111234",
		nonce: 7n,
		callData: "0xdeadbeef",
		accountGasLimits: packUints(500_000n, 200_000n),
		preVerificationGas: 50_000n,
		gasFees: packUints(1_000_000_000n, 2_000_000_000n),
		paymasterVerificationGasLimit: 150_000n,
		paymasterPostOpGasLimit: 100_000n,
		tenantId: tenantIdToBytes16("11111111-2222-3333-4444-555555555555"),
		validUntil: 1_800_000_000,
		validAfter: 0,
		feeWei: 100_000_000_000_000n,
	};

	it("gives the same address and signature as the local signer for the same key", async () => {
		for (const highS of [false, true]) {
			const hsm = createHsmSponsorshipSigner(
				createKmsSignerAdapter({
					keyRef: KEY_ARN,
					client: fakeKms({ highS }).client,
				}),
			);
			const local = createLocalSponsorshipSigner(KEY);
			expect(hsm.keyId).toBe(KEY_ARN);
			await expect(hsm.address()).resolves.toBe(await local.address());
			await expect(hsm.signAuthorisation(payload)).resolves.toBe(
				await local.signAuthorisation(payload),
			);
		}
	});

	it("reports unavailable while KMS refuses Sign, and ok when it signs again", async () => {
		const options: FakeKmsOptions = { failSign: true };
		let now = 1_000_000;
		const hsm = createHsmSponsorshipSigner(
			createKmsSignerAdapter({
				keyRef: KEY_ARN,
				client: fakeKms(options).client,
				now: () => now,
			}),
		);
		await expect(hsm.health()).resolves.toBe("unavailable");
		options.failSign = false;
		now += 5_000;
		await expect(hsm.health()).resolves.toBe("ok");
	});
});

describe("the stock entry point's signer (src/index.ts)", () => {
	const env = (extra: Record<string, string>) =>
		({
			NODE_ENV: "test",
			GIANO_DEPLOYMENT_CLASS: "testnet",
			GIANO_ENVIRONMENT: "test",
			LOG_LEVEL: "error",
			DATABASE_URL: "postgres://u:p@localhost:5432/db",
			CHAIN_ID: "31337",
			RPC_URL: "http://localhost:8545",
			BUNDLER_URL: "http://localhost:4337",
			ENTRYPOINT_ADDRESS: "0x433709009B8330FDa32311DF1C2AFA402eD8D009",
			FACTORY_ADDRESS: "0x2222222222222222222222222222222222222222",
			SPONSORSHIP_ENABLED: "true",
			SPONSORSHIP_PAYMASTER_ADDRESS:
				"0x15a2075f2407427C5dd0BDe9d1966c48BD70E2f2",
			METRICS_BEARER_TOKEN: "test-metrics-token-0123456789",
			...extra,
		}) as NodeJS.ProcessEnv;

	it("builds a KMS adapter only for hsm with sponsorship on", () => {
		const hsm = loadConfig(
			env({
				SPONSORSHIP_SIGNER_KIND: "hsm",
				SPONSORSHIP_SIGNER_KEY_REF: KEY_ARN,
			}),
		);
		expect(sponsorshipSignerAdapterFor(hsm)?.keyId).toBe(KEY_ARN);
		expect(
			sponsorshipSignerAdapterFor({ ...hsm, SPONSORSHIP_ENABLED: false }),
		).toBeUndefined();
		const local = loadConfig(
			env({
				SPONSORSHIP_SIGNER_KIND: "local",
				SPONSORSHIP_SIGNER_KEY_REF: KEY,
			}),
		);
		expect(sponsorshipSignerAdapterFor(local)).toBeUndefined();
	});

	it("wires the KMS adapter into the HSM signer, and local stays as it was", async () => {
		for (const kind of ["hsm", "local"] as const) {
			const config = loadConfig(
				env({
					SPONSORSHIP_SIGNER_KIND: kind,
					SPONSORSHIP_SIGNER_KEY_REF: kind === "hsm" ? KEY_ARN : KEY,
				}),
			);
			const kms = fakeKms();
			// buildApp never connects: the pool opens a connection only for a query, and the chain
			// policy seed, the one query it runs at start, is off.
			const { db, pool } = createDb(config.DATABASE_URL);
			const app = await buildApp({
				config,
				db,
				seedChainPolicies: false,
				hsmSignerAdapter: sponsorshipSignerAdapterFor(config, {
					client: kms.client,
				}),
			});
			try {
				const [chain] = app.chains.all;
				await expect(chain?.sponsorship?.health()).resolves.toBe("ok");
				// The HSM signer's health is the KMS signing probe; the local signer reaches no KMS.
				expect(kms.calls.Sign).toBe(kind === "hsm" ? 1 : 0);
			} finally {
				await app.close();
				await pool.end();
			}
		}
	});

	it("refuses hsm without an adapter, naming where the stock one comes from", async () => {
		const config = loadConfig(
			env({
				SPONSORSHIP_SIGNER_KIND: "hsm",
				SPONSORSHIP_SIGNER_KEY_REF: KEY_ARN,
			}),
		);
		const { db, pool } = createDb(config.DATABASE_URL);
		try {
			await expect(
				buildApp({ config, db, seedChainPolicies: false }),
			).rejects.toThrow(/sponsorshipSignerAdapterFor/);
		} finally {
			await pool.end();
		}
	});
});
