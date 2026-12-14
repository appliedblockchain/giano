import { describe, expect, it } from "vitest";
import {
	ANVIL_KEY,
	ConfigError,
	DEFAULT_ENTRYPOINT,
	loadConfig,
	WELL_KNOWN_DEV_ADDRESSES,
} from "../src/config.js";

const KEY = `0x${"11".repeat(32)}`;
const chain = (extra: Record<string, unknown> = {}) => ({
	chainId: 31337,
	name: "Devnet A",
	rpcUrl: "http://anvil:8545",
	...extra,
});
const env = (
	chains: unknown[] = [chain()],
	extra: Record<string, string> = {},
) => ({
	GIANO_CHAINS: JSON.stringify(chains),
	BUNDLER_EXECUTOR_PRIVATE_KEYS: KEY,
	...extra,
});

describe("loadConfig", () => {
	it("requires the chain document and executor keys", () => {
		expect(() => loadConfig({ BUNDLER_EXECUTOR_PRIVATE_KEYS: KEY })).toThrow(
			/GIANO_CHAINS is required/,
		);
		expect(() =>
			loadConfig({ GIANO_CHAINS: JSON.stringify([chain()]) }),
		).toThrow(/BUNDLER_EXECUTOR_PRIVATE_KEYS is required/);
		expect(() =>
			loadConfig(env([chain()], { BUNDLER_EXECUTOR_PRIVATE_KEYS: "0x1234" })),
		).toThrow(ConfigError);
		expect(() =>
			loadConfig(
				env([chain()], { BUNDLER_EXECUTOR_PRIVATE_KEYS: `${KEY},${KEY}` }),
			),
		).toThrow(/same key twice/);
	});

	it("refuses the Anvil key outside dev mode", () => {
		expect(() =>
			loadConfig(env([chain()], { BUNDLER_EXECUTOR_PRIVATE_KEYS: ANVIL_KEY })),
		).toThrow(/well-known Anvil key/);
		expect(() =>
			loadConfig(
				env([chain()], {
					BUNDLER_EXECUTOR_PRIVATE_KEYS: `${KEY},${ANVIL_KEY}`,
					GIANO_DEV_MODE: "yes",
				}),
			),
		).toThrow(/well-known Anvil key/);
	});

	it("refuses every well-known Anvil account key outside dev mode", () => {
		// Anvil/Hardhat account 1 and account 9 of the public test mnemonic.
		for (const key of [
			"0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
			"0x2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6",
		]) {
			expect(() =>
				loadConfig(env([chain()], { BUNDLER_EXECUTOR_PRIVATE_KEYS: key })),
			).toThrow(/well-known Anvil key/);
		}
	});

	it("lists Hardhat's 20 default accounts as well-known", () => {
		expect(WELL_KNOWN_DEV_ADDRESSES.size).toBe(20);
		expect(
			WELL_KNOWN_DEV_ADDRESSES.has(
				"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
			),
		).toBe(true);
		expect(
			WELL_KNOWN_DEV_ADDRESSES.has(
				"0xa0Ee7A142d267C1f36714E4a8F75612F20a79720",
			),
		).toBe(true);
		// Hardhat account 19: the last default account, beyond Anvil's 10.
		expect(
			WELL_KNOWN_DEV_ADDRESSES.has(
				"0x8626f6940E2eb28930eFb4CeF49B2d1F2C9C1199",
			),
		).toBe(true);
	});

	it("allows the Anvil key in dev mode, with a warning", () => {
		const config = loadConfig(
			env([chain()], {
				BUNDLER_EXECUTOR_PRIVATE_KEYS: ANVIL_KEY,
				GIANO_DEV_MODE: "true",
			}),
		);
		expect(config.warnings.join("\n")).toMatch(/GIANO_DEV_MODE=true/);
		expect(config.executors).toEqual([
			{ kind: "local", privateKey: ANVIL_KEY },
		]);
	});

	it("applies defaults, per chain and process-wide", () => {
		const config = loadConfig(env());
		expect(config).toMatchObject({
			port: 4337,
			resubmitTimeoutMs: 30_000,
			maxReplacements: 3,
			warnings: [],
		});
		expect(config.chains).toEqual([
			{
				chainId: 31337,
				name: "Devnet A",
				rpcUrl: "http://anvil:8545",
				entryPoint: DEFAULT_ENTRYPOINT,
				chainType: "auto",
				maxBlockRange: 2000n,
				stateOverride: true,
				lookupRpcUrl: undefined,
			},
		]);
	});

	it("serves every chain in the document, with one lane per key on each", () => {
		const second = `0x${"22".repeat(32)}`;
		const config = loadConfig(
			env(
				[
					chain(),
					chain({
						chainId: 84532,
						name: "Base Sepolia",
						rpcUrl: "https://base",
					}),
				],
				{ BUNDLER_EXECUTOR_PRIVATE_KEYS: `${KEY}, ${second}` },
			),
		);
		expect(config.chains.map((entry) => entry.chainId)).toEqual([31337, 84532]);
		expect(config.executors).toEqual([
			{ kind: "local", privateKey: KEY },
			{ kind: "local", privateKey: second },
		]);
	});

	it("reads its own section, and the shared entryPoint", () => {
		const entryPoint = "0x1111111111111111111111111111111111111111";
		const [resolved] = loadConfig(
			env([
				chain({
					entryPoint,
					bundler: {
						rpcUrl: "http://submission:8545",
						chainType: "op-stack",
						maxBlockRange: 500,
					},
				}),
			]),
		).chains;
		expect(resolved).toMatchObject({
			rpcUrl: "http://submission:8545",
			entryPoint,
			chainType: "op-stack",
			maxBlockRange: 500n,
		});
	});

	it("reads the lookups' own RPC when the section names one", () => {
		const [resolved] = loadConfig(
			env([
				chain({
					rpcUrl: "https://public-rpc:3002",
					bundler: {
						rpcUrl: "http://submission:8545",
						lookupRpcUrl: "https://public-rpc:3002",
					},
				}),
			]),
		).chains;
		expect(resolved).toMatchObject({
			rpcUrl: "http://submission:8545",
			lookupRpcUrl: "https://public-rpc:3002",
		});
		expect(() =>
			loadConfig(env([chain({ bundler: { lookupRpcUrl: "not a url" } })])),
		).toThrow(/GIANO_CHAINS: 0\.bundler\.lookupRpcUrl/);
	});

	it("skips chains whose bundler section disables it, and refuses a document that leaves it nothing", () => {
		const config = loadConfig(
			env([
				chain(),
				chain({ chainId: 8453, name: "Base", bundler: { enabled: false } }),
			]),
		);
		expect(config.chains.map((entry) => entry.chainId)).toEqual([31337]);
		expect(() =>
			loadConfig(env([chain({ bundler: { enabled: false } })])),
		).toThrow(/enables no chain/);
	});

	it("accepts the other services' sections as-is, and validates its own strictly", () => {
		expect(() =>
			loadConfig(
				env([
					chain({
						sponsorshipPaymaster: "0xf98b56de62ce88cEb70A9155582248cDBf2D0718",
						walletApi: { factory: "0x2", anything: true },
						paymasterAdmin: { refreshSeconds: 5 },
					}),
				]),
			),
		).not.toThrow();
		expect(() =>
			loadConfig(env([chain({ bundler: { chaintype: "op-stack" } })])),
		).toThrow(/chaintype/);
		expect(() => loadConfig(env([chain({ bundlerUrl: "http://x" })]))).toThrow(
			/bundlerUrl/,
		);
	});

	it("refuses a malformed or duplicated document", () => {
		expect(() => loadConfig({ ...env(), GIANO_CHAINS: "{" })).toThrow(
			/not valid JSON/,
		);
		expect(() => loadConfig(env([chain(), chain()]))).toThrow(
			/duplicate chainId 31337/,
		);
		expect(() => loadConfig(env([]))).toThrow(/at least one chain/);
	});

	it("refuses the single-chain variables GIANO_CHAINS replaced", () => {
		expect(() =>
			loadConfig({ ...env(), BUNDLER_RPC_URL: "http://anvil:8545" }),
		).toThrow(/no longer read: BUNDLER_RPC_URL/);
		expect(() =>
			loadConfig({
				...env(),
				ALTO_EXECUTOR_PRIVATE_KEYS: KEY,
				ALTO_SAFE_MODE: "true",
			}),
		).toThrow(/no longer read: ALTO_EXECUTOR_PRIVATE_KEYS, ALTO_SAFE_MODE/);
	});

	it("names the right problem for a bad number", () => {
		expect(() => loadConfig(env([chain()], { BUNDLER_PORT: "abc" }))).toThrow(
			/BUNDLER_PORT must be a number/,
		);
		expect(() =>
			loadConfig(env([chain()], { BUNDLER_PORT: "8080.5" })),
		).toThrow(/BUNDLER_PORT must be a positive integer/);
		expect(() => loadConfig(env([chain()], { BUNDLER_PORT: "-1" }))).toThrow(
			/BUNDLER_PORT must be a positive integer/,
		);
	});

	it("treats empty values as unset", () => {
		expect(
			loadConfig({ ...env(), BUNDLER_PORT: "", BUNDLER_RPC_URL: "" }).port,
		).toBe(4337);
	});
});

const ARN_A =
	"arn:aws:kms:eu-west-2:123456789012:key/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
const ARN_B =
	"arn:aws:kms:eu-west-2:123456789012:key/mrk-0123456789abcdef0123456789abcdef";
const ARN_C =
	"arn:aws-us-gov:kms:us-gov-west-1:123456789012:key/11111111-2222-3333-4444-555555555555";
const hsmEnv = (extra: Record<string, string> = {}) => ({
	GIANO_CHAINS: JSON.stringify([chain()]),
	BUNDLER_EXECUTOR_KIND: "hsm",
	BUNDLER_EXECUTOR_KEY_REFS: `${ARN_A},${ARN_B},${ARN_C}`,
	...extra,
});

/** Spec `bundler-executor-keys`: "Executor keys come from the environment or from KMS". */
describe("loadConfig: executor kinds", () => {
	it("keeps local keys working when BUNDLER_EXECUTOR_KIND is unset", () => {
		const config = loadConfig(env());
		expect(config.executorKind).toBe("local");
		expect(config.executors).toEqual([{ kind: "local", privateKey: KEY }]);
		expect(
			loadConfig(env([chain()], { BUNDLER_EXECUTOR_KIND: "local" }))
				.executorKind,
		).toBe("local");
	});

	it("reads one KMS key ARN per lane with BUNDLER_EXECUTOR_KIND=hsm", () => {
		const config = loadConfig(
			hsmEnv({ BUNDLER_EXECUTOR_KEY_REFS: ` ${ARN_A}, ${ARN_B} ,${ARN_C}` }),
		);
		expect(config.executorKind).toBe("hsm");
		expect(config.executors).toEqual([
			{ kind: "hsm", keyRef: ARN_A },
			{ kind: "hsm", keyRef: ARN_B },
			{ kind: "hsm", keyRef: ARN_C },
		]);
		expect(config.warnings).toEqual([]);
	});

	it("reads an empty executor variable as unset, as the AWS compose file passes the one the kind does not use", () => {
		expect(
			loadConfig(
				env([chain()], {
					BUNDLER_EXECUTOR_KIND: "local",
					BUNDLER_EXECUTOR_KEY_REFS: "",
				}),
			).executors,
		).toEqual(loadConfig(env()).executors);
		expect(
			loadConfig(
				hsmEnv({
					BUNDLER_EXECUTOR_KEY_REFS: ARN_A,
					BUNDLER_EXECUTOR_PRIVATE_KEYS: "",
				}),
			).executors,
		).toEqual([{ kind: "hsm", keyRef: ARN_A }]);
		// Neither set: the bundler's own start-up check, which compose cannot make by kind.
		expect(() =>
			loadConfig(
				env([chain()], {
					BUNDLER_EXECUTOR_PRIVATE_KEYS: "",
					BUNDLER_EXECUTOR_KEY_REFS: "",
				}),
			),
		).toThrow(/BUNDLER_EXECUTOR_PRIVATE_KEYS is required/);
		expect(() =>
			loadConfig(
				hsmEnv({
					BUNDLER_EXECUTOR_KEY_REFS: "",
					BUNDLER_EXECUTOR_PRIVATE_KEYS: "",
				}),
			),
		).toThrow(/BUNDLER_EXECUTOR_KEY_REFS is required/);
	});

	it("refuses a mixed configuration, naming both variables", () => {
		expect(() =>
			loadConfig(hsmEnv({ BUNDLER_EXECUTOR_PRIVATE_KEYS: KEY })),
		).toThrow(
			/BUNDLER_EXECUTOR_KIND=hsm and BUNDLER_EXECUTOR_PRIVATE_KEYS are both set/,
		);
		expect(() =>
			loadConfig(env([chain()], { BUNDLER_EXECUTOR_KEY_REFS: ARN_A })),
		).toThrow(
			/BUNDLER_EXECUTOR_KEY_REFS is set but BUNDLER_EXECUTOR_KIND is local/,
		);
	});

	it("requires key references with hsm, and refuses an unknown kind", () => {
		expect(() =>
			loadConfig({
				GIANO_CHAINS: JSON.stringify([chain()]),
				BUNDLER_EXECUTOR_KIND: "hsm",
			}),
		).toThrow(
			/BUNDLER_EXECUTOR_KEY_REFS is required with BUNDLER_EXECUTOR_KIND=hsm/,
		);
		expect(() =>
			loadConfig(hsmEnv({ BUNDLER_EXECUTOR_KEY_REFS: " , " })),
		).toThrow(/BUNDLER_EXECUTOR_KEY_REFS is empty/);
		expect(() =>
			loadConfig(env([chain()], { BUNDLER_EXECUTOR_KIND: "kms" })),
		).toThrow(/BUNDLER_EXECUTOR_KIND must be local or hsm/);
	});

	it("refuses a value that is not a KMS key ARN, an alias ARN included, without echoing it", () => {
		for (const [index, bad] of [
			"arn:aws:kms:eu-west-2:123456789012:alias/giano-executor-1",
			"alias/giano-executor-1",
			"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
			KEY,
			"executor-1",
		].entries()) {
			const refs = [ARN_A, bad].join(",");
			let message = "";
			try {
				loadConfig(hsmEnv({ BUNDLER_EXECUTOR_KEY_REFS: refs }));
			} catch (error) {
				message = (error as Error).message;
			}
			expect(message, `case ${index}`).toMatch(
				/BUNDLER_EXECUTOR_KEY_REFS entry 2 is not a KMS key ARN .*an alias ARN is not accepted/,
			);
			expect(message, `case ${index}`).not.toContain(bad);
		}
	});

	it("refuses a repeated key ARN", () => {
		expect(() =>
			loadConfig(
				hsmEnv({ BUNDLER_EXECUTOR_KEY_REFS: `${ARN_A},${ARN_B},${ARN_A}` }),
			),
		).toThrow(/BUNDLER_EXECUTOR_KEY_REFS lists the same key ARN twice/);
	});
});
