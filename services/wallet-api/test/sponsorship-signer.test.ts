import type { Address, Hex } from "viem";
import { keccak256, recoverTypedDataAddress, size, slice } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.js";
import {
	encodePaymasterData,
	encodeStubPaymasterData,
	PAYMASTER_DATA_VERSION,
	tenantIdToBytes16,
} from "../src/services/paymaster-contract.js";
import {
	ignoredSignerKindWarning,
	parseSignerKeyRef,
} from "../src/services/signer-key-ref.js";
import { packUints } from "../src/services/sponsorship-service.js";
import {
	AUTHORISATION_TYPES,
	type AuthorisationPayload,
	authorisationDomain,
	createLocalSponsorshipSigner,
	paymasterReleaseVerifiesAuthorisation,
	toTypedDataMessage,
} from "../src/services/sponsorship-signer.js";

const KEY =
	"0x0000000000000000000000000000000000000000000000000000000000005160" as Hex;
const PAYMASTER = "0x15a2075f2407427C5dd0BDe9d1966c48BD70E2f2" as Address;
const SENDER = "0x1111111111111111111111111111111111111234" as Address;
const TENANT_UUID = "11111111-2222-3333-4444-555555555555";

const payload: AuthorisationPayload = {
	chainId: 31337,
	paymaster: PAYMASTER,
	sender: SENDER,
	nonce: 7n,
	initCode: "0x",
	callData: "0xdeadbeef",
	accountGasLimits: packUints(500_000n, 200_000n),
	preVerificationGas: 50_000n,
	gasFees: packUints(1_000_000_000n, 2_000_000_000n),
	paymasterVerificationGasLimit: 150_000n,
	paymasterPostOpGasLimit: 100_000n,
	tenantId: tenantIdToBytes16(TENANT_UUID),
	validUntil: 1_800_000_000,
	validAfter: 0,
	feeWei: 100_000_000_000_000n,
};

describe("tenant id", () => {
	// The contract keys on a 16-byte id, and `tenants.id` is already immutable, unique and never
	// reused — so it is used directly rather than introducing a second identifier to keep in step.
	it("is the tenant UUID with its dashes removed", () => {
		expect(tenantIdToBytes16(TENANT_UUID)).toBe(
			"0x11111111222233334444555555555555",
		);
		expect(size(tenantIdToBytes16(TENANT_UUID))).toBe(16);
	});

	it("refuses anything that is not a UUID", () => {
		expect(() => tenantIdToBytes16("alpha")).toThrow();
		expect(() => tenantIdToBytes16("0x1234")).toThrow();
	});
});

describe("paymasterData layout", () => {
	const signature = `0x${"ab".repeat(65)}` as Hex;
	const signerAddress = privateKeyToAccount(KEY).address;
	const encoded = encodePaymasterData({
		tenantId: tenantIdToBytes16(TENANT_UUID),
		validUntil: payload.validUntil,
		validAfter: payload.validAfter,
		feeWei: payload.feeWei,
		signer: signerAddress,
		signature,
	});

	// These offsets are the contract's OFFSET_* constants. A mismatch here is the single most
	// likely place for a cross-language bug, and on chain it would surface as BadPaymasterData.
	it("places every field at the offset the contract reads it from", () => {
		expect(slice(encoded, 0, 1)).toBe("0x01");
		expect(PAYMASTER_DATA_VERSION).toBe(1);
		expect(slice(encoded, 1, 17)).toBe("0x11111111222233334444555555555555");
		expect(BigInt(slice(encoded, 17, 23))).toBe(BigInt(payload.validUntil));
		expect(BigInt(slice(encoded, 23, 29))).toBe(0n);
		expect(BigInt(slice(encoded, 29, 45))).toBe(payload.feeWei);
		expect(slice(encoded, 45, 65).toLowerCase()).toBe(
			signerAddress.toLowerCase(),
		);
		expect(slice(encoded, 65)).toBe(signature);
	});

	it("is exactly 130 bytes for an ECDSA signature — the contract's minimum length", () => {
		expect(size(encoded)).toBe(130);
	});

	// Gas estimation runs against the stub, so a stub shorter than the real thing would produce a
	// preVerificationGas too low for the operation that eventually lands.
	it("produces a stub of the same length as a real authorisation", () => {
		const stub = encodeStubPaymasterData({
			tenantId: tenantIdToBytes16(TENANT_UUID),
			validUntil: payload.validUntil,
			validAfter: payload.validAfter,
			feeWei: payload.feeWei,
			signer: signerAddress,
		});
		expect(size(stub)).toBe(size(encoded));
		expect(slice(stub, 65)).toBe(`0x${"00".repeat(65)}`);
	});
});

describe("the local signer", () => {
	const signer = createLocalSponsorshipSigner(KEY, "test-key");

	it("reports the address the contract must have in its signer set", async () => {
		expect(await signer.address()).toBe(privateKeyToAccount(KEY).address);
	});

	it("signs the EIP-712 authorisation so it recovers to that address", async () => {
		const signature = await signer.signAuthorisation(payload);
		const recovered = await recoverTypedDataAddress({
			domain: authorisationDomain(payload.chainId, payload.paymaster),
			types: AUTHORISATION_TYPES,
			primaryType: "SponsorshipAuthorisation",
			message: toTypedDataMessage(
				payload,
				keccak256(payload.callData),
				keccak256(payload.initCode),
			),
			signature,
		});
		expect(recovered).toBe(await signer.address());
	});

	it("produces a 65-byte signature, which is what the layout budgets for", async () => {
		expect(size(await signer.signAuthorisation(payload))).toBe(65);
	});

	describe("what the signature binds", () => {
		// Each of these is something the user controls, so anything the backend does not sign is
		// something the user could otherwise choose freely.
		const cases: Array<[string, Partial<AuthorisationPayload>]> = [
			["the chain", { chainId: 1 }],
			[
				"the paymaster address",
				{ paymaster: "0x2222222222222222222222222222222222222222" as Address },
			],
			[
				"the sender",
				{ sender: "0x3333333333333333333333333333333333333333" as Address },
			],
			["the nonce", { nonce: 8n }],
			[
				"the initCode (factory and factoryData)",
				{ initCode: "0x2222222222222222222222222222222222222222deadbeef" },
			],
			["the calldata", { callData: "0xbeefdead" }],
			["the gas limits", { accountGasLimits: packUints(500_001n, 200_000n) }],
			["the fees", { gasFees: packUints(1_000_000_000n, 3_000_000_000n) }],
			["the paymaster gas limits", { paymasterPostOpGasLimit: 100_001n }],
			[
				"the tenant that pays",
				{ tenantId: tenantIdToBytes16("99999999-2222-3333-4444-555555555555") },
			],
			["the validity window", { validUntil: 1_800_000_001 }],
			["the fee charged", { feeWei: 1n }],
		];

		it.each(cases)("binds %s", async (_label, change) => {
			const original = await signer.signAuthorisation(payload);
			const altered = await signer.signAuthorisation({ ...payload, ...change });
			expect(altered).not.toBe(original);
		});
	});

	it("reports itself healthy", async () => {
		expect(await signer.health()).toBe("ok");
	});
});

describe("paymasterReleaseVerifiesAuthorisation", () => {
	// v4 added initCodeHash to SponsorshipAuthorisation: earlier paymasters recover another signer.
	it("accepts v4 and later, refuses earlier releases and names that are not v<N>", () => {
		for (const release of ["v4", "v5", "v12"])
			expect(paymasterReleaseVerifiesAuthorisation(release)).toBe(true);
		for (const release of ["v1", "v2", "v3", "4", "v4-rc", ""])
			expect(paymasterReleaseVerifiesAuthorisation(release)).toBe(false);
	});
});

describe("packUints", () => {
	it("packs two 128-bit values the way the EntryPoint does", () => {
		expect(packUints(1n, 2n)).toBe(`0x${"0".repeat(31)}1${"0".repeat(31)}2`);
		expect(size(packUints(0n, 0n))).toBe(32);
	});
});

describe("config: where the sponsorship signer key lives (ABIP-8, docs/key-ceremony.md)", () => {
	const env = (extra: Record<string, string>) =>
		({
			NODE_ENV: "test",
			GIANO_ENVIRONMENT: "test",
			LOG_LEVEL: "error",
			DATABASE_URL: "postgres://u:p@localhost:5432/x",
			CHAIN_ID: "31337",
			RPC_URL: "http://a:8545",
			BUNDLER_URL: "http://a:4337",
			ENTRYPOINT_ADDRESS: "0x0000000071727De22E5E9d8BAf0edAc6f37da032",
			FACTORY_ADDRESS: "0x2222222222222222222222222222222222222222",
			SPONSORSHIP_ENABLED: "true",
			SPONSORSHIP_PAYMASTER_ADDRESS: PAYMASTER,
			SPONSORSHIP_SIGNER_KEY_REF: KEY,
			METRICS_BEARER_TOKEN: "test-metrics-token-0123456789",
			...extra,
		}) as NodeJS.ProcessEnv;

	it("refuses an in-process key in a production deployment with sponsorship on", () => {
		expect(() =>
			loadConfig(env({ GIANO_DEPLOYMENT_CLASS: "production" })),
		).toThrow(
			/SPONSORSHIP_SIGNER_KEY_REF: must be a KMS key ARN .* when GIANO_DEPLOYMENT_CLASS=production/,
		);
	});

	it("accepts an in-process key in a self-hosted production install that runs in a TEE", () => {
		const config = loadConfig(
			env({
				GIANO_ENVIRONMENT: "reference",
				GIANO_DEPLOYMENT_CLASS: "production",
				GIANO_KEY_CUSTODY: "tee",
				// production requires a stated relay policy (G6); this test is about the key only
				USEROP_ALLOWED_TARGETS: "any",
				USEROP_ALLOWED_PAYMASTERS: "any",
				USEROP_MAX_FEE_PER_GAS: "100000000000",
				USEROP_MAX_PRIORITY_FEE_PER_GAS: "10000000000",
			}),
		);
		expect(config.SPONSORSHIP_SIGNER_KEY_REF).toBe(KEY);
		expect(config.GIANO_KEY_CUSTODY).toBe("tee");
	});

	it("refuses GIANO_KEY_CUSTODY=tee on any environment but reference", () => {
		for (const GIANO_ENVIRONMENT of ["test", "prd"])
			expect(() =>
				loadConfig(
					env({
						GIANO_ENVIRONMENT,
						GIANO_DEPLOYMENT_CLASS: "production",
						GIANO_KEY_CUSTODY: "tee",
					}),
				),
			).toThrow(
				/GIANO_KEY_CUSTODY: applies only to GIANO_ENVIRONMENT=reference/,
			);
	});

	it("refuses GIANO_KEY_CUSTODY=tee outside reference with sponsorship off", () => {
		expect(() =>
			loadConfig(
				env({
					GIANO_ENVIRONMENT: "prd",
					GIANO_DEPLOYMENT_CLASS: "production",
					GIANO_KEY_CUSTODY: "tee",
					SPONSORSHIP_ENABLED: "false",
				}),
			),
		).toThrow(/GIANO_KEY_CUSTODY: applies only to GIANO_ENVIRONMENT=reference/);
	});

	it("treats an empty GIANO_KEY_CUSTODY as unset and still refuses the key", () => {
		expect(() =>
			loadConfig(
				env({ GIANO_DEPLOYMENT_CLASS: "production", GIANO_KEY_CUSTODY: "" }),
			),
		).toThrow(
			/SPONSORSHIP_SIGNER_KEY_REF: must be a KMS key ARN .* when GIANO_DEPLOYMENT_CLASS=production/,
		);
	});

	it("refuses an unknown GIANO_KEY_CUSTODY", () => {
		expect(() =>
			loadConfig(
				env({ GIANO_DEPLOYMENT_CLASS: "production", GIANO_KEY_CUSTODY: "vm" }),
			),
		).toThrow(/GIANO_KEY_CUSTODY/);
	});

	it("accepts an in-process key on a testnet deployment", () => {
		expect(
			loadConfig(env({ GIANO_DEPLOYMENT_CLASS: "testnet" }))
				.SPONSORSHIP_SIGNER_KEY_REF,
		).toBe(KEY);
	});

	describe("the key's format gives the kind (OpenSpec sponsorship-signer-self-hosted, design D2)", () => {
		const KEY_ARN =
			"arn:aws:kms:eu-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
		const INVALID = {
			"an alias ARN":
				"arn:aws:kms:eu-west-2:111122223333:alias/giano-sponsorship-signer",
			"a hex key that is one character too short": KEY.slice(0, -1),
			"a hex key with no 0x": KEY.slice(2),
			"a plain string": "giano-sponsorship-signer",
			"a space": " ",
		};

		it("reads a KMS key ARN as hsm, a hex key as local, and an empty or unset value as no signer", () => {
			expect(parseSignerKeyRef(KEY_ARN)).toEqual({
				kind: "hsm",
				keyRef: KEY_ARN,
			});
			expect(parseSignerKeyRef(KEY)).toEqual({
				kind: "local",
				privateKey: KEY,
			});
			expect(parseSignerKeyRef("")).toBeUndefined();
			expect(parseSignerKeyRef(undefined)).toBeUndefined();
		});

		it("accepts a KMS key ARN, also in a production deployment", () => {
			for (const GIANO_DEPLOYMENT_CLASS of ["testnet", "production"])
				expect(
					loadConfig(
						env({
							GIANO_DEPLOYMENT_CLASS,
							SPONSORSHIP_SIGNER_KEY_REF: KEY_ARN,
						}),
					).SPONSORSHIP_SIGNER_KEY_REF,
				).toBe(KEY_ARN);
		});

		describe("in a TEE install (OpenSpec tee-service-keys, design D1)", () => {
			const teeEnv = (extra: Record<string, string> = {}) =>
				env({
					GIANO_ENVIRONMENT: "reference",
					GIANO_KEY_CUSTODY: "tee",
					// production in `reference` requires a stated relay policy (G6)
					USEROP_ALLOWED_TARGETS: "any",
					USEROP_ALLOWED_PAYMASTERS: "any",
					USEROP_MAX_FEE_PER_GAS: "100000000000",
					USEROP_MAX_PRIORITY_FEE_PER_GAS: "10000000000",
					...extra,
				});

			it.each(["testnet", "production"])(
				"refuses a KMS key ARN in the %s class, whatever SPONSORSHIP_SIGNER_KIND says, and never shows it",
				(GIANO_DEPLOYMENT_CLASS) => {
					for (const extra of [
						{},
						{ SPONSORSHIP_SIGNER_KIND: "local" },
						{ SPONSORSHIP_SIGNER_KIND: "hsm" },
					] as Record<string, string>[]) {
						let message = "";
						try {
							loadConfig(
								teeEnv({
									GIANO_DEPLOYMENT_CLASS,
									SPONSORSHIP_SIGNER_KEY_REF: KEY_ARN,
									...extra,
								}),
							);
						} catch (error) {
							message = (error as Error).message;
						}
						expect(message).toMatch(
							/SPONSORSHIP_SIGNER_KEY_REF: .* when GIANO_KEY_CUSTODY=tee: a KMS key is outside the TEE/,
						);
						expect(message).not.toContain(KEY_ARN);
					}
				},
			);

			it.each(["testnet", "production"])(
				"accepts a local key in the %s class",
				(GIANO_DEPLOYMENT_CLASS) => {
					expect(
						loadConfig(teeEnv({ GIANO_DEPLOYMENT_CLASS }))
							.SPONSORSHIP_SIGNER_KEY_REF,
					).toBe(KEY);
				},
			);

			it("does not read the key with sponsorship disabled", () => {
				expect(() =>
					loadConfig(
						teeEnv({
							GIANO_DEPLOYMENT_CLASS: "production",
							SPONSORSHIP_ENABLED: "false",
							SPONSORSHIP_SIGNER_KEY_REF: KEY_ARN,
						}),
					),
				).not.toThrow();
			});
		});

		it("accepts a KMS key ARN in a self-hosted install outside a TEE", () => {
			expect(() =>
				loadConfig(
					env({
						GIANO_ENVIRONMENT: "reference",
						GIANO_DEPLOYMENT_CLASS: "testnet",
						SPONSORSHIP_SIGNER_KEY_REF: KEY_ARN,
					}),
				),
			).not.toThrow();
		});

		it.each(Object.entries(INVALID))(
			"refuses %s, naming the variable and both formats, and never the value",
			(_name, value) => {
				expect(parseSignerKeyRef(value)).toBe("invalid");
				for (const GIANO_DEPLOYMENT_CLASS of ["testnet", "production"]) {
					let message = "";
					try {
						loadConfig(
							env({
								GIANO_DEPLOYMENT_CLASS,
								SPONSORSHIP_SIGNER_KEY_REF: value,
							}),
						);
					} catch (error) {
						message = (error as Error).message;
					}
					expect(message).toContain(
						"SPONSORSHIP_SIGNER_KEY_REF: must be a KMS key ARN (arn:<partition>:kms:<region>:<account>:key/<key id>) or a 32-byte hex private key",
					);
					if (value.trim()) expect(message).not.toContain(value);
				}
			},
		);

		it("never shows a local key that production refuses", () => {
			let message = "";
			try {
				loadConfig(env({ GIANO_DEPLOYMENT_CLASS: "production" }));
			} catch (error) {
				message = (error as Error).message;
			}
			expect(message).toContain("SPONSORSHIP_SIGNER_KEY_REF");
			expect(message).not.toContain(KEY.slice(2));
		});

		it("requires a key only in a TEE (design D3)", () => {
			// Outside a TEE a platform admin can set the key later, so wallet-api starts without one.
			for (const GIANO_DEPLOYMENT_CLASS of ["testnet", "production"])
				for (const GIANO_ENVIRONMENT of ["test", "reference"])
					expect(() =>
						loadConfig(
							env({
								GIANO_ENVIRONMENT,
								GIANO_DEPLOYMENT_CLASS,
								SPONSORSHIP_SIGNER_KEY_REF: "",
								// production in `reference` requires a stated relay policy (G6)
								USEROP_ALLOWED_TARGETS: "any",
								USEROP_ALLOWED_PAYMASTERS: "any",
								USEROP_MAX_FEE_PER_GAS: "100000000000",
								USEROP_MAX_PRIORITY_FEE_PER_GAS: "10000000000",
							}),
						),
					).not.toThrow();
			// In a TEE the environment chooses the signer, so nothing else could ever set the key.
			expect(() =>
				loadConfig(
					env({
						GIANO_ENVIRONMENT: "reference",
						GIANO_DEPLOYMENT_CLASS: "testnet",
						GIANO_KEY_CUSTODY: "tee",
						SPONSORSHIP_SIGNER_KEY_REF: "",
					}),
				),
			).toThrow(
				/SPONSORSHIP_SIGNER_KEY_REF.*required when SPONSORSHIP_ENABLED=true and GIANO_KEY_CUSTODY=tee/s,
			);
		});

		it("ignores SPONSORSHIP_SIGNER_KIND, and warns only when it has a value", () => {
			for (const SPONSORSHIP_SIGNER_KIND of ["hsm", "local", "other"]) {
				const set = env({
					GIANO_DEPLOYMENT_CLASS: "testnet",
					SPONSORSHIP_SIGNER_KIND,
				});
				expect(loadConfig(set)).not.toHaveProperty("SPONSORSHIP_SIGNER_KIND");
				expect(ignoredSignerKindWarning(set)).toMatch(
					/SPONSORSHIP_SIGNER_KIND is ignored and can be removed/,
				);
			}
			expect(
				ignoredSignerKindWarning(env({ SPONSORSHIP_SIGNER_KIND: "" })),
			).toBeUndefined();
			expect(ignoredSignerKindWarning(env({}))).toBeUndefined();
		});

		it("names both kinds in the warning when SPONSORSHIP_SIGNER_KIND differs from the key's format", () => {
			const warning = (
				SPONSORSHIP_SIGNER_KIND: string,
				SPONSORSHIP_SIGNER_KEY_REF: string | undefined,
			) =>
				ignoredSignerKindWarning({
					...env({ SPONSORSHIP_SIGNER_KIND }),
					SPONSORSHIP_SIGNER_KEY_REF,
				});
			const kmsKey = warning("local", KEY_ARN);
			expect(kmsKey).toMatch(/is ignored and can be removed/);
			expect(kmsKey).toMatch(
				/It says local, but .* is a KMS key ARN \(hsm\), .* is that KMS key/,
			);
			expect(kmsKey).not.toContain(KEY_ARN);
			const localKey = warning("hsm", KEY);
			expect(localKey).toMatch(/is ignored and can be removed/);
			expect(localKey).toMatch(
				/It says hsm, but .* is a private key \(local\), .* is that local key/,
			);
			expect(localKey).not.toContain(KEY.slice(2));

			// The kinds agree, there is no usable key to compare with, or the variable names no kind.
			const plain = warning("local", KEY);
			expect(plain).not.toMatch(/It says/);
			for (const [kind, key] of [
				["hsm", KEY_ARN],
				["hsm", ""],
				["local", undefined],
				["local", KEY.slice(0, -1)],
				["other", KEY_ARN],
				// A private key put in the wrong variable is not shown.
				[KEY, KEY_ARN],
			] as [string, string | undefined][])
				expect(warning(kind, key)).toBe(plain);
		});
	});
});

describe("config: the /metrics bearer token", () => {
	const env = (extra: Record<string, string | undefined>) =>
		({
			NODE_ENV: "test",
			GIANO_ENVIRONMENT: "test",
			LOG_LEVEL: "error",
			DATABASE_URL: "postgres://u:p@localhost:5432/x",
			CHAIN_ID: "31337",
			RPC_URL: "http://a:8545",
			BUNDLER_URL: "http://a:4337",
			ENTRYPOINT_ADDRESS: "0x0000000071727De22E5E9d8BAf0edAc6f37da032",
			FACTORY_ADDRESS: "0x2222222222222222222222222222222222222222",
			...extra,
		}) as NodeJS.ProcessEnv;

	it.each(["testnet", "production"])(
		"refuses to start without a token when GIANO_DEPLOYMENT_CLASS=%s",
		(deploymentClass) => {
			expect(() =>
				loadConfig(env({ GIANO_DEPLOYMENT_CLASS: deploymentClass })),
			).toThrow(/METRICS_BEARER_TOKEN: required when GIANO_DEPLOYMENT_CLASS/);
		},
	);

	it("treats an empty token as unset", () => {
		expect(() =>
			loadConfig(
				env({ GIANO_DEPLOYMENT_CLASS: "testnet", METRICS_BEARER_TOKEN: "" }),
			),
		).toThrow(/METRICS_BEARER_TOKEN: required/);
	});

	it("starts with a token on a testnet deployment", () => {
		expect(
			loadConfig(
				env({
					GIANO_DEPLOYMENT_CLASS: "testnet",
					METRICS_BEARER_TOKEN: "test-metrics-token-0123456789",
				}),
			).METRICS_BEARER_TOKEN,
		).toBe("test-metrics-token-0123456789");
	});

	it("still allows an open /metrics on a development deployment", () => {
		expect(
			loadConfig(env({ GIANO_DEPLOYMENT_CLASS: "development" }))
				.METRICS_BEARER_TOKEN,
		).toBeUndefined();
	});
});
