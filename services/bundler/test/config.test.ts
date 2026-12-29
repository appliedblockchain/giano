import { randomBytes } from "node:crypto";
import { gianoAddresses } from "@appliedblockchain/giano-contracts";
import { getAddress } from "viem";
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
		expect(config.executors[0].address).toBe(
			"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
		);
	});

	it("applies defaults, per chain and process-wide", () => {
		const config = loadConfig(env());
		expect(config).toMatchObject({
			port: 4337,
			resubmitTimeoutMs: 30_000,
			maxReplacements: 3,
			minPriorityFeePercent: 50,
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
				// no sponsorship paymaster configured, and none in the registry for a devnet
				trustedPaymasters: [],
				trustedFactories: [],
			},
		]);
	});

	it("trusts the deployment's own factory: wallet-api's, else the registry's", () => {
		const own = "0x00000000000000000000000000000000000fac70";
		const config = loadConfig(
			env([
				chain({ walletApi: { factory: own } }),
				chain({ chainId: 84532, name: "Base Sepolia" }),
				// wallet-api's section is not this service's to refuse
				chain({
					chainId: 11155111,
					name: "Sepolia",
					walletApi: { factory: "0x12" },
				}),
			]),
		);
		expect(config.chains.map((entry) => entry.trustedFactories)).toEqual([
			[getAddress(own)],
			[gianoAddresses[84532]?.factory],
			[gianoAddresses[11155111]?.factory].filter(Boolean),
		]);
	});

	it("takes walletApi.factory in any letter case, as wallet-api does", () => {
		// Mixed case with a wrong checksum: wallet-api accepts it, so the bundler must name the same
		// factory, not fall back to the registry's and refuse the deployments wallet-api relays.
		const own = "0x9C01925d07527a7920031196396a9c37421715a2";
		const config = loadConfig(
			env([chain({ chainId: 84532, walletApi: { factory: own } })]),
		);
		expect(config.chains[0].trustedFactories).toEqual([
			getAddress(own.toLowerCase()),
		]);
	});

	it("reads an optional BUNDLER_AUTH_TOKEN, and treats an empty one as unset", () => {
		expect(loadConfig(env()).authToken).toBeUndefined();
		expect(
			loadConfig(env([chain()], { BUNDLER_AUTH_TOKEN: "" })).authToken,
		).toBeUndefined();
		// Made at run time: a literal here reads as a committed secret to the secret scan.
		const token = `Tk-${randomBytes(24).toString("hex")}`;
		expect(
			loadConfig(env([chain()], { BUNDLER_AUTH_TOKEN: token })).authToken,
		).toBe(token);
	});

	it("refuses a BUNDLER_AUTH_TOKEN that is short, repetitive, a placeholder or not header-safe, without quoting it", () => {
		const good = `Tk-${randomBytes(24).toString("hex")}`;
		const [head, tail] = [good.slice(0, 16), good.slice(16)];
		for (const [token, reason] of [
			[good.slice(0, 31), /at least 32 characters/],
			["a".repeat(64), /too repetitive/],
			["abababababababababababababababababab", /too repetitive/],
			["changeme-changeme-changeme-0123456789", /placeholder/],
			["REPLACE-with-your-token-0123456789abcdef", /placeholder/],
			[`${head} ${tail}`, /printable ASCII/],
			[`${head}\n${tail}`, /printable ASCII/],
			[`${head}é${tail}`, /printable ASCII/],
		] as const) {
			let message = "";
			try {
				loadConfig(env([chain()], { BUNDLER_AUTH_TOKEN: token }));
			} catch (error) {
				expect(error).toBeInstanceOf(ConfigError);
				message = (error as Error).message;
			}
			expect(message).toMatch(/^FATAL: BUNDLER_AUTH_TOKEN /);
			expect(message).toMatch(reason);
			expect(message).not.toContain(token);
		}
	});

	it("trusts the chain's sponsorship paymaster and any listed in bundler.trustedPaymasters", () => {
		const own = "0x00000000000000000000000000000000000beef1";
		const other = "0x00000000000000000000000000000000000beef2";
		const config = loadConfig(
			env([
				chain({
					sponsorshipPaymaster: own,
					bundler: { trustedPaymasters: [other, own] },
				}),
				// the registry's sponsorship paymaster, when the entry names none
				chain({ chainId: 84532, name: "Base Sepolia" }),
			]),
		);
		expect(config.chains.map((entry) => entry.trustedPaymasters)).toEqual([
			[getAddress(own), getAddress(other)],
			[gianoAddresses[84532]?.sponsorshipPaymaster],
		]);
		expect(() =>
			loadConfig(env([chain({ bundler: { trustedPaymasters: ["0x12"] } })])),
		).toThrow(/trustedPaymasters/);
	});

	it("reads the least priority fee as a percent of the market's, from 0 to 100", () => {
		expect(
			loadConfig(env([chain()], { BUNDLER_MIN_PRIORITY_FEE_PERCENT: "25" }))
				.minPriorityFeePercent,
		).toBe(25);
		expect(
			loadConfig(env([chain()], { BUNDLER_MIN_PRIORITY_FEE_PERCENT: "0" }))
				.minPriorityFeePercent,
		).toBe(0);
		expect(() =>
			loadConfig(env([chain()], { BUNDLER_MIN_PRIORITY_FEE_PERCENT: "150" })),
		).toThrow(/BUNDLER_MIN_PRIORITY_FEE_PERCENT/);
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
		expect(config.executors).toHaveLength(2);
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
