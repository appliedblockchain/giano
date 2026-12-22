import {
	hexToBigInt,
	keccak256,
	recoverAddress,
	size,
	slice,
	stringToHex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { describe, expect, it } from "vitest";
import { buildApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import { createDb } from "../src/db/index.js";
import { parseKmsKeyArn } from "../src/services/kms-key-arn.js";
import {
	createKmsSignerAdapter,
	KMS_PROBE_DIGEST,
} from "../src/services/kms-signer-adapter.js";
import { tenantIdToBytes16 } from "../src/services/paymaster-contract.js";
import { packUints } from "../src/services/sponsorship-service.js";
import {
	type AuthorisationPayload,
	createHsmSponsorshipSigner,
	createLocalSponsorshipSigner,
} from "../src/services/sponsorship-signer.js";
import {
	type FakeKmsOptions,
	fakeKms,
	KEY,
	KEY_ARN,
	OTHER_KEY,
	SECP256K1_N,
} from "./fake-kms.js";

/** The KMS adapter against a fake KMS client (`fake-kms.ts`) that holds a known key. */

const ACCOUNT = privateKeyToAccount(KEY);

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

	it("does not echo a refused key reference, which could be a private key", () => {
		let message = "";
		try {
			createKmsSignerAdapter({ keyRef: KEY });
		} catch (error) {
			message = (error as Error).message;
		}
		expect(message).toMatch(/key ARN/);
		expect(message).not.toContain(KEY.slice(2));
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
		initCode: "0x",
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

	it("builds the app for hsm with no adapter passed: the AWS KMS adapter is the default", async () => {
		const config = loadConfig(
			env({
				SPONSORSHIP_SIGNER_KIND: "hsm",
				SPONSORSHIP_SIGNER_KEY_REF: KEY_ARN,
			}),
		);
		// buildApp never connects: the pool opens a connection only for a query, and the seed is off.
		const { db, pool } = createDb(config.DATABASE_URL);
		try {
			const app = await buildApp({ config, db, seedChainPolicies: false });
			expect(app.sponsorshipSigner?.environmentChooses).toBe(false);
			await app.close();
		} finally {
			await pool.end();
		}
	});

	it("lets the environment choose the signer only in a TEE, also in a self-hosted install with a console", async () => {
		const reference = {
			GIANO_ENVIRONMENT: "reference",
			SPONSORSHIP_SIGNER_KIND: "local",
			SPONSORSHIP_SIGNER_KEY_REF: KEY,
		};
		for (const [extra, environmentChooses] of [
			[{}, false],
			[{ GIANO_CONSOLE_DOMAIN: "console.example.com" }, false],
			[{ GIANO_KEY_CUSTODY: "tee" }, true],
			[
				{
					GIANO_KEY_CUSTODY: "tee",
					GIANO_CONSOLE_DOMAIN: "console.example.com",
				},
				true,
			],
		] as const) {
			const config = loadConfig(env({ ...reference, ...extra }));
			const { db, pool } = createDb(config.DATABASE_URL);
			try {
				const app = await buildApp({ config, db, seedChainPolicies: false });
				expect(app.sponsorshipSigner?.environmentChooses).toBe(
					environmentChooses,
				);
				await app.close();
			} finally {
				await pool.end();
			}
		}
	});

	it("accepts hsm with no key ARN in every environment outside a TEE, and refuses it in a TEE", () => {
		for (const environment of [
			"test",
			"reference",
			"local-dev",
			"local-sepolia",
		])
			expect(() =>
				loadConfig(
					env({
						SPONSORSHIP_SIGNER_KIND: "hsm",
						GIANO_ENVIRONMENT: environment,
					}),
				),
			).not.toThrow();
		expect(() =>
			loadConfig(
				env({
					SPONSORSHIP_SIGNER_KIND: "hsm",
					GIANO_ENVIRONMENT: "reference",
					GIANO_KEY_CUSTODY: "tee",
				}),
			),
		).toThrow(
			/SPONSORSHIP_SIGNER_KEY_REF: required .* in a TEE, only the environment can give the key/,
		);
		// When it is set, it is still checked as a key ARN.
		expect(() =>
			loadConfig(
				env({
					SPONSORSHIP_SIGNER_KIND: "hsm",
					SPONSORSHIP_SIGNER_KEY_REF:
						"arn:aws:kms:eu-west-2:111122223333:alias/giano-sponsorship-signer-1",
				}),
			),
		).toThrow(/must be a KMS key ARN/);
		// A local signer still needs its key, also in a self-hosted install.
		for (const environment of ["test", "reference"])
			expect(() =>
				loadConfig(
					env({
						SPONSORSHIP_SIGNER_KIND: "local",
						GIANO_ENVIRONMENT: environment,
					}),
				),
			).toThrow(
				/SPONSORSHIP_SIGNER_KEY_REF: required when SPONSORSHIP_ENABLED=true/,
			);
	});
});
