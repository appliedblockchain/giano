import assert from "node:assert";
import {
	ENTRYPOINT_V09_ADDRESS,
	entryPointRuntimeCode,
	gianoAddresses,
	type ReleaseContractName,
} from "@appliedblockchain/giano-contracts";
import Fastify from "fastify";
import { keccak256, type PublicClient } from "viem";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import connectorPackage from "../../../packages/connector/package.json" with {
	type: "json",
};
import { REMOVED_CHAIN_ENV } from "../src/config/chains.js";
import { loadConfig } from "../src/config.js";
import chainPlugin from "../src/plugins/chain.js";
import errorHandlerPlugin from "../src/plugins/error-handler.js";
import {
	describeFailure,
	isFatalFailure,
	PAYMASTER_LOG_REQUESTS_AT_BOOT,
	PAYMASTER_LOG_REQUESTS_PER_CHECK,
	probeDivergence,
	recoveryDivergence,
	recoveryVerified,
	verifyChain,
} from "../src/services/chain-verify.js";
import {
	type ChainRegistry,
	type ChainServices,
	chainTypeOnce,
} from "../src/services/chains.js";
import { ceremonyHelpers } from "./helpers/ceremony.js";
import { oneChainEnv } from "./helpers/chains.js";
import { sendUserOperation } from "./helpers/relay.js";
import {
	startTestStack,
	stopTestStack,
	TENANT_A,
	type TestContext,
} from "./setup.js";

/** Any address will do: nothing compares a contract's address with a constant. */
const FACTORY = "0x9c01925D07527A7920031196396A9c37421715A2" as const;
const IMPLEMENTATION = "0x44EF48A4BEaD5571B3B13b81400EA7930e5810D6" as const;
const PAYMASTER_IMPLEMENTATION = "0x326549c3600BFA31CB44213Df0576AE79E70E4aC";

const BASE_ENV = {
	NODE_ENV: "test",
	GIANO_DEPLOYMENT_CLASS: "development",
	GIANO_ENVIRONMENT: "test",
	LOG_LEVEL: "error",
	DATABASE_URL: "postgres://u:p@localhost:5432/x",
} as NodeJS.ProcessEnv;

describe("config: the chain list", () => {
	it("serves one chain from a one-entry GIANO_CHAINS: N = 1, not a separate mode (MC-47, MC-132)", () => {
		const config = loadConfig({
			...BASE_ENV,
			...oneChainEnv({
				rpcUrl: "http://a:8545",
				bundlerUrl: "http://a:4337",
				policy: {
					allowedPaymasters: ["0x1000000000000000000000000000000000000001"],
				},
			}),
		});
		expect(config.CHAINS).toHaveLength(1);
		expect(config.CHAINS[0]).toMatchObject({
			chainId: 31337,
			rpcUrl: "http://a:8545",
			bundlerUrl: "http://a:4337",
			factory: "0x2222222222222222222222222222222222222222",
		});
		// an address list is the chain entry's own, never the deployment's (MC-61)
		expect(config.CHAINS[0].policy.allowedPaymasters).toEqual({
			value: ["0x1000000000000000000000000000000000000001"],
			source: "GIANO_CHAINS",
		});
		// and none of the variables that named a chain before is part of the configuration
		for (const name of Object.keys(REMOVED_CHAIN_ENV))
			expect(config).not.toHaveProperty(name);
		expect(config.CHAINS[0].name).not.toMatch(/^\d+$/); // never a bare number (MC-81)
	});

	it("walletApi.implementation gives a chain outside the registry its implementation", () => {
		const config = loadConfig({
			...BASE_ENV,
			...oneChainEnv({
				rpcUrl: "http://a:8545",
				bundlerUrl: "http://a:4337",
				implementation: "0x3333333333333333333333333333333333333333",
			}),
		});
		expect(config.CHAINS[0].implementation).toBe(
			"0x3333333333333333333333333333333333333333",
		);
	});

	it("accepts GIANO_CHAINS, resolving registry defaults per chain (MC-46)", () => {
		// The registry holds a chain once its deployment record is committed; stand one in for Base
		// the way gen:addresses would write it.
		gianoAddresses[8453] = {
			entryPoint: ENTRYPOINT_V09_ADDRESS,
			factory: FACTORY,
			implementation: IMPLEMENTATION,
		};
		try {
			const config = loadConfig({
				...BASE_ENV,
				GIANO_CHAINS: JSON.stringify([
					{
						chainId: 8453,
						name: "Base",
						rpcUrl: "http://a:8545",
						walletApi: { bundlerUrl: "http://a:4337" },
					},
					{
						chainId: 31338,
						name: "Devnet B",
						rpcUrl: "http://b:8545",
						entryPoint: "0x433709009B8330FDa32311DF1C2AFA402eD8D009",
						walletApi: {
							bundlerUrl: "http://b:4337",
							factory: FACTORY,
						},
					},
				]),
			});
			expect(config.CHAINS.map((chain) => chain.chainId)).toEqual([
				8453, 31338,
			]);
			// Base's addresses default from the contracts registry
			expect(config.CHAINS[0].factory).toBe(FACTORY);
			expect(config.CHAINS[0].implementation).toBe(IMPLEMENTATION);
			// a chain the registry does not list has no implementation unless walletApi names one
			expect(config.CHAINS[1].implementation).toBeUndefined();
		} finally {
			delete gianoAddresses[8453];
		}
	});

	it("a custom factory without an implementation is not paired with the registry's implementation", () => {
		gianoAddresses[8453] = {
			entryPoint: ENTRYPOINT_V09_ADDRESS,
			factory: FACTORY,
			implementation: IMPLEMENTATION,
		};
		try {
			const custom = "0x2222222222222222222222222222222222222222";
			const config = loadConfig({
				...BASE_ENV,
				GIANO_CHAINS: JSON.stringify([
					{
						chainId: 8453,
						name: "Base",
						rpcUrl: "http://a:8545",
						walletApi: { bundlerUrl: "http://a:4337", factory: custom },
					},
				]),
			});
			// verifyChain compares the factory's own clone target, not the registry's implementation
			expect(config.CHAINS[0].factory).toBe(custom);
			expect(config.CHAINS[0].implementation).toBeUndefined();
		} finally {
			delete gianoAddresses[8453];
		}
	});

	it("walletApi.implementation overrides the registry's wallet implementation (per-chain addresses)", () => {
		gianoAddresses[8453] = {
			entryPoint: ENTRYPOINT_V09_ADDRESS,
			factory: FACTORY,
			implementation: IMPLEMENTATION,
		};
		try {
			const config = loadConfig({
				...BASE_ENV,
				GIANO_CHAINS: JSON.stringify([
					{
						chainId: 8453,
						name: "Base",
						rpcUrl: "http://a:8545",
						walletApi: {
							bundlerUrl: "http://a:4337",
							factory: "0x3333333333333333333333333333333333333333",
							implementation: "0x4444444444444444444444444444444444444444",
						},
					},
				]),
			});
			expect(config.CHAINS[0].factory).toBe(
				"0x3333333333333333333333333333333333333333",
			);
			expect(config.CHAINS[0].implementation).toBe(
				"0x4444444444444444444444444444444444444444",
			);
			expect(() =>
				loadConfig({
					...BASE_ENV,
					GIANO_CHAINS: JSON.stringify([
						{
							chainId: 8453,
							name: "Base",
							rpcUrl: "http://a:8545",
							walletApi: {
								bundlerUrl: "http://a:4337",
								implementation: "not an address",
							},
						},
					]),
				}),
			).toThrow();
		} finally {
			delete gianoAddresses[8453];
		}
	});

	it("refuses a chain that is neither in the registry nor given its addresses", () => {
		expect(() =>
			loadConfig({
				...BASE_ENV,
				GIANO_CHAINS: JSON.stringify([
					{
						chainId: 424242,
						name: "Unregistered",
						rpcUrl: "http://a:8545",
						walletApi: { bundlerUrl: "http://a:4337" },
					},
				]),
			}),
		).toThrow(
			/chain 424242: entryPoint required — the chain is not in the giano-contracts address registry/,
		);
	});

	describe("the document giano-bundler shares", () => {
		const chain = (extra: Record<string, unknown> = {}) => ({
			chainId: 31337,
			name: "A",
			rpcUrl: "http://a:8545",
			entryPoint: "0x433709009B8330FDa32311DF1C2AFA402eD8D009",
			walletApi: { factory: FACTORY },
			...extra,
		});

		it("submits to <BUNDLER_BASE_URL>/<chainId> unless walletApi.bundlerUrl says otherwise", () => {
			const config = loadConfig({
				...BASE_ENV,
				BUNDLER_BASE_URL: "http://bundler:4337/",
				GIANO_CHAINS: JSON.stringify([
					chain(),
					chain({
						chainId: 31338,
						name: "B",
						walletApi: {
							factory: FACTORY,
							bundlerUrl: "https://external.example/rpc",
						},
					}),
				]),
			});
			expect(config.CHAINS.map((resolved) => resolved.bundlerUrl)).toEqual([
				"http://bundler:4337/31337",
				"https://external.example/rpc",
			]);
		});

		it("reads the shared sponsorshipPaymaster, the one paymaster-admin administers", () => {
			const paymaster = "0xf98b56de62ce88cEb70A9155582248cDBf2D0718";
			const config = loadConfig({
				...BASE_ENV,
				BUNDLER_BASE_URL: "http://bundler:4337",
				GIANO_CHAINS: JSON.stringify([
					chain({ sponsorshipPaymaster: paymaster }),
				]),
			});
			expect(config.CHAINS[0].sponsorshipPaymaster).toBe(paymaster);
		});

		it("needs a bundler for every chain", () => {
			expect(() =>
				loadConfig({ ...BASE_ENV, GIANO_CHAINS: JSON.stringify([chain()]) }),
			).toThrow(/BUNDLER_BASE_URL.*31337 names no walletApi.bundlerUrl/s);
			expect(() =>
				loadConfig({
					...BASE_ENV,
					BUNDLER_BASE_URL: "http://bundler:4337",
					GIANO_CHAINS: JSON.stringify([
						chain({ bundler: { enabled: false } }),
					]),
				}),
			).toThrow(/bundler.enabled is false, so walletApi.bundlerUrl must name/);
		});

		it("accepts the bundler's section as-is, and validates its own strictly", () => {
			const env = { ...BASE_ENV, BUNDLER_BASE_URL: "http://bundler:4337" };
			expect(() =>
				loadConfig({
					...env,
					GIANO_CHAINS: JSON.stringify([
						chain({
							bundler: { chainType: "op-stack", anything: 1 },
							paymasterAdmin: { refreshSeconds: 5 },
						}),
					]),
				}),
			).not.toThrow();
			expect(() =>
				loadConfig({
					...env,
					GIANO_CHAINS: JSON.stringify([
						chain({ walletApi: { factory: FACTORY, factroy: "0x" } }),
					]),
				}),
			).toThrow(/factroy/);
		});

		it("takes the registry's paymaster deployment block only for the registry's paymaster", () => {
			const registered = gianoAddresses[19874];
			assert(
				registered?.sponsorshipPaymaster,
				"19874 has a registry paymaster",
			);
			const env = { ...BASE_ENV, BUNDLER_BASE_URL: "http://bundler:4337" };
			const deployBlockOf = (extra: Record<string, unknown>) =>
				loadConfig({
					...env,
					GIANO_CHAINS: JSON.stringify([
						{
							chainId: 19874,
							name: "Silent Data",
							rpcUrl: "http://a:8545",
							...extra,
						},
					]),
				}).CHAINS[0].sponsorshipPaymasterDeployBlock;
			const block = BigInt(registered.sponsorshipPaymasterDeployBlock ?? -1);
			expect(deployBlockOf({})).toBe(block);
			expect(
				deployBlockOf({
					sponsorshipPaymaster: registered.sponsorshipPaymaster.toLowerCase(),
				}),
			).toBe(block);
			expect(
				deployBlockOf({
					sponsorshipPaymaster: "0xf98b56de62ce88cEb70A9155582248cDBf2D0718",
				}),
			).toBeUndefined();
		});

		it("reads the bundler's chainType, so both services decide OP Stack the same way", () => {
			const env = { ...BASE_ENV, BUNDLER_BASE_URL: "http://bundler:4337" };
			const chainTypeOf = (extra: Record<string, unknown>) =>
				loadConfig({ ...env, GIANO_CHAINS: JSON.stringify([chain(extra)]) })
					.CHAINS[0].chainType;
			expect(chainTypeOf({ bundler: { chainType: "op-stack" } })).toBe(
				"op-stack",
			);
			expect(chainTypeOf({ bundler: { chainType: "default" } })).toBe(
				"default",
			);
			expect(chainTypeOf({ bundler: {} })).toBe("auto");
			expect(chainTypeOf({})).toBe("auto");
			// The bundler refuses to boot on this; wallet-api detects rather than refuses.
			expect(chainTypeOf({ bundler: { chainType: "arbitrum" } })).toBe("auto");
			// A disabled bundler never checks its section, so wallet-api detects instead.
			expect(
				chainTypeOf({
					bundler: { enabled: false, chainType: "default" },
					walletApi: {
						factory: FACTORY,
						bundlerUrl: "https://bundler.example/1",
					},
				}),
			).toBe("auto");
		});

		it("refuses the pre-sections flat shape rather than guessing at it", () => {
			expect(() =>
				loadConfig({
					...BASE_ENV,
					GIANO_CHAINS: JSON.stringify([
						{
							...chain(),
							walletApi: undefined,
							bundlerUrl: "http://a:4337",
							factory: FACTORY,
						},
					]),
				}),
			).toThrow(/bundlerUrl|factory/);
		});

		it("does not take BUNDLER_BASE_URL as a way to name a chain", () => {
			expect(() =>
				loadConfig({ ...BASE_ENV, BUNDLER_BASE_URL: "http://b:4337" }),
			).toThrow(/GIANO_CHAINS must be set/);
		});
	});

	describe("the variables that named one chain before (design D2)", () => {
		const SET: Record<keyof typeof REMOVED_CHAIN_ENV, string> = {
			CHAIN_ID: "31337",
			RPC_URL: "http://a:8545",
			BUNDLER_URL: "http://a:4337",
			ENTRYPOINT_ADDRESS: "0x433709009B8330FDa32311DF1C2AFA402eD8D009",
			FACTORY_ADDRESS: FACTORY,
			IMPLEMENTATION_ADDRESS: IMPLEMENTATION,
			SPONSORSHIP_PAYMASTER_ADDRESS:
				"0x1000000000000000000000000000000000000001",
			USEROP_ALLOWED_TARGETS: "any",
			USEROP_ALLOWED_PAYMASTERS: "0x1000000000000000000000000000000000000001",
		};
		const failure = (env: NodeJS.ProcessEnv): string => {
			try {
				loadConfig(env);
			} catch (error) {
				return (error as Error).message;
			}
			return "";
		};

		it.each([
			["CHAIN_ID", "`chainId`"],
			["RPC_URL", "`rpcUrl`"],
			["BUNDLER_URL", "`walletApi.bundlerUrl`"],
			["ENTRYPOINT_ADDRESS", "`entryPoint`"],
			["FACTORY_ADDRESS", "`walletApi.factory`"],
			["IMPLEMENTATION_ADDRESS", "`walletApi.implementation`"],
			["SPONSORSHIP_PAYMASTER_ADDRESS", "`sponsorshipPaymaster`"],
			["USEROP_ALLOWED_TARGETS", "`walletApi.policy.allowedTargets`"],
			["USEROP_ALLOWED_PAYMASTERS", "`walletApi.policy.allowedPaymasters`"],
		] as const)(
			"refuses %s by name beside a valid GIANO_CHAINS, naming %s",
			(name, replacement) => {
				const message = failure({
					...BASE_ENV,
					...oneChainEnv(),
					[name]: SET[name],
				});
				expect(message).toContain(
					`${name}: \`${name}\` is no longer read: set ${replacement} in the \`GIANO_CHAINS\` entry`,
				);
				// Only the variable that is set is named.
				for (const other of Object.keys(SET))
					if (other !== name) expect(message).not.toContain(`\`${other}\``);
			},
		);

		it("covers every removed variable", () => {
			expect(Object.keys(SET).sort()).toEqual(
				Object.keys(REMOVED_CHAIN_ENV).sort(),
			);
		});

		it("refuses the whole former shorthand, naming each variable and that GIANO_CHAINS is missing", () => {
			const message = failure({
				...BASE_ENV,
				CHAIN_ID: "31337",
				RPC_URL: "http://a:8545",
				BUNDLER_URL: "http://a:4337",
			});
			expect(message).toContain("GIANO_CHAINS must be set");
			expect(message).toContain(
				"`RPC_URL` is no longer read: set `rpcUrl` in the `GIANO_CHAINS` entry",
			);
			expect(message).toContain("`CHAIN_ID` is no longer read");
			expect(message).toContain("`BUNDLER_URL` is no longer read");
		});

		it("refuses a removed variable whatever it holds: its value is never parsed", () => {
			expect(
				failure({ ...BASE_ENV, ...oneChainEnv(), RPC_URL: "not a url" }),
			).toContain("`RPC_URL` is no longer read");
		});

		it("accepts a removed variable left empty, as a compose file or a chart leaves it", () => {
			const config = loadConfig({
				...BASE_ENV,
				...oneChainEnv(),
				CHAIN_ID: "",
				RPC_URL: " ",
				USEROP_ALLOWED_TARGETS: "",
			});
			expect(config.CHAINS.map((chain) => chain.chainId)).toEqual([31337]);
		});
	});

	it("refuses a configuration that names no chain at all", () => {
		expect(() => loadConfig({ ...BASE_ENV })).toThrow(
			/GIANO_CHAINS must be set/,
		);
		expect(() => loadConfig({ ...BASE_ENV, GIANO_CHAINS: "" })).toThrow(
			/GIANO_CHAINS must be set/,
		);
	});

	it("refuses duplicate chain ids", () => {
		const entry = {
			chainId: 31337,
			name: "A",
			rpcUrl: "http://a:8545",
			entryPoint: "0x433709009B8330FDa32311DF1C2AFA402eD8D009",
			walletApi: { bundlerUrl: "http://a:4337", factory: FACTORY },
		};
		expect(() =>
			loadConfig({ ...BASE_ENV, GIANO_CHAINS: JSON.stringify([entry, entry]) }),
		).toThrow(/duplicate chainId/);
	});

	it("refuses a chain-agnostic address-valued env var (MC-61)", () => {
		expect(() =>
			loadConfig({
				...BASE_ENV,
				GIANO_CHAINS: JSON.stringify([
					{
						chainId: 31337,
						name: "A",
						rpcUrl: "http://a:8545",
						entryPoint: "0x433709009B8330FDa32311DF1C2AFA402eD8D009",
						walletApi: {
							bundlerUrl: "http://a:4337",
							factory: FACTORY,
						},
					},
				]),
				USEROP_ALLOWED_TARGETS: "0x1000000000000000000000000000000000000001",
			}),
		).toThrow(/`USEROP_ALLOWED_TARGETS` is no longer read/);
	});
});

// ── requireChain: per-request resolution (MC-51–MC-55, §9.3) ─────────────────────

function fakeChain(
	chainId: number,
	status: "ready" | "unavailable" = "ready",
): ChainServices {
	return {
		chainId,
		status,
		descriptor: { chainId },
	} as unknown as ChainServices;
}

function fakeRegistry(chains: ChainServices[]): ChainRegistry {
	const byId = new Map(chains.map((chain) => [chain.chainId, chain]));
	return {
		get: (chainId) => {
			const chain = byId.get(chainId);
			if (!chain) throw new Error("unknown");
			return chain;
		},
		tryGet: (chainId) => byId.get(chainId),
		get sole() {
			if (chains.length !== 1) throw new Error("sole with several chains");
			return chains[0];
		},
		get all() {
			return chains;
		},
		get size() {
			return chains.length;
		},
		servedChainIds: () => chains.map((chain) => chain.chainId),
		anyReady: () => {
			const ready = chains.find((chain) => chain.status === "ready");
			if (!ready) throw new Error("no chain is currently available");
			return ready;
		},
		checkSignerSet: async () => {},
	};
}

async function appWithChains(chains: ChainServices[]) {
	const app = Fastify({ logger: false });
	// requireChain throws its refusals; the error handler answers them, as in the real app.
	await app.register(errorHandlerPlugin);
	await app.register(chainPlugin, { registry: fakeRegistry(chains) });
	const resolved = async (request: { chain: ChainServices | null }) => {
		assert(request.chain, "expected requireChain to set request.chain");
		return { resolved: request.chain.chainId };
	};
	// The two places a route names its chain: the query, and the path.
	app.post("/probe", { preHandler: app.requireChain }, resolved);
	app.post("/probe/:chainId", { preHandler: app.requireChain }, resolved);
	return app;
}

describe("requireChain", () => {
	it("resolves a served chain named in the query", async () => {
		const app = await appWithChains([fakeChain(31337), fakeChain(31338)]);
		const response = await app.inject({
			method: "POST",
			url: "/probe?chainId=31338",
			payload: {},
		});
		expect(response.json()).toEqual({ resolved: 31338 });
	});

	it("resolves a served chain named in the path", async () => {
		const app = await appWithChains([fakeChain(31337), fakeChain(31338)]);
		const response = await app.inject({
			method: "POST",
			url: "/probe/31338",
			payload: {},
		});
		expect(response.json()).toEqual({ resolved: 31338 });
	});

	it("refuses omission on a deployment that serves one chain: the chain is never implied (MC-53)", async () => {
		const app = await appWithChains([fakeChain(31337)]);
		const response = await app.inject({
			method: "POST",
			url: "/probe",
			payload: {},
		});
		expect(response.statusCode).toBe(400);
		expect(response.json()).toMatchObject({
			error: "chain-required",
			servedChainIds: [31337],
		});
	});

	it("refuses omission when several chains are served — never guesses (MC-53)", async () => {
		const app = await appWithChains([fakeChain(31337), fakeChain(31338)]);
		const response = await app.inject({
			method: "POST",
			url: "/probe",
			payload: {},
		});
		expect(response.statusCode).toBe(400);
		expect(response.json()).toMatchObject({
			error: "chain-required",
			servedChainIds: [31337, 31338],
		});
	});

	it("refuses an unserved chain with a distinct, machine-readable reason (MC-52)", async () => {
		const app = await appWithChains([fakeChain(31337)]);
		for (const url of ["/probe?chainId=10", "/probe/10"]) {
			const response = await app.inject({ method: "POST", url, payload: {} });
			expect(response.statusCode).toBe(400);
			expect(response.json()).toMatchObject({
				error: "unsupported-chain",
				servedChainIds: [31337],
			});
		}
	});

	it('distinguishes "not served" (permanent) from "temporarily unavailable" (retryable) (MC-55)', async () => {
		const app = await appWithChains([
			fakeChain(31337),
			fakeChain(31338, "unavailable"),
		]);
		const response = await app.inject({
			method: "POST",
			url: "/probe?chainId=31338",
			payload: {},
		});
		expect(response.statusCode).toBe(503);
		expect(response.json()).toMatchObject({ error: "chain-unavailable" });
	});

	it.each([
		["a chainId field", { chainId: 31338 }],
		["an ERC-7677 params[2]", { params: [{}, "0x", "0x7a6a"] }],
	])("does not read the chain from a body: %s", async (_name, payload) => {
		const app = await appWithChains([fakeChain(31337), fakeChain(31338)]);
		const unnamed = await app.inject({
			method: "POST",
			url: "/probe",
			payload,
		});
		expect(unnamed.statusCode).toBe(400);
		expect(unnamed.json()).toMatchObject({ error: "chain-required" });
		// And a body cannot override the chain the route names.
		const named = await app.inject({
			method: "POST",
			url: "/probe/31337",
			payload,
		});
		expect(named.json()).toEqual({ resolved: 31337 });
	});
});

// ── verifyChain: the boot-time gate (§3.5, §4.2) ─────────────────────────────────

type FakeClientBehaviour = {
	chainId?: number | Error;
	code?: Record<string, string>;
	implementation?: string;
	/** What the implementation's entryPoint() returns. */
	boundEntryPoint?: string;
	probeAddress?: string;
	/** What the paymaster proxy's ERC-1967 implementation slot holds. */
	paymasterImplementation?: string;
	/** What entryPoint() returns at these (lower-case) addresses, e.g. the paymaster proxy's. */
	entryPointAt?: Record<string, string>;
};

function fakeClient(behaviour: FakeClientBehaviour): PublicClient {
	return {
		async getChainId() {
			if (behaviour.chainId instanceof Error) throw behaviour.chainId;
			return behaviour.chainId ?? 31337;
		},
		async getCode({ address }: { address: string }) {
			const code = behaviour.code?.[address.toLowerCase()];
			if (code !== undefined) return code;
			// The EntryPoint runs its real runtime; every other address the stand-in release code.
			return address.toLowerCase() === ENTRYPOINT_V09_ADDRESS.toLowerCase()
				? entryPointRuntimeCode(
						typeof behaviour.chainId === "number" ? behaviour.chainId : 31337,
					)
				: "0xabcd";
		},
		async getStorageAt() {
			return `0x${(behaviour.paymasterImplementation ?? PAYMASTER_IMPLEMENTATION).slice(2).padStart(64, "0")}`;
		},
		async readContract({
			address,
			functionName,
		}: {
			address: string;
			functionName: string;
		}) {
			if (functionName === "implementation")
				return behaviour.implementation ?? IMPLEMENTATION;
			if (functionName === "entryPoint")
				return (
					behaviour.entryPointAt?.[address.toLowerCase()] ??
					behaviour.boundEntryPoint ??
					ENTRYPOINT_V09_ADDRESS
				);
			if (functionName === "getAddress")
				return (
					behaviour.probeAddress ?? "0x00000000000000000000000000000000000abcde"
				);
			throw new Error(`unexpected read: ${functionName}`);
		},
	} as unknown as PublicClient;
}

const descriptor = {
	chainId: 31337,
	name: "A",
	rpcUrl: "http://a",
	bundlerUrl: "http://a-b",
	entryPoint: "0x433709009B8330FDa32311DF1C2AFA402eD8D009" as const,
	factory: FACTORY,
	implementation: IMPLEMENTATION,
	policy: {},
};

/** The fake client's default code (`0xabcd`) stands in for every release contract's code. */
const fakeRelease = (_contract: ReleaseContractName, code: string) =>
	code === "0xabcd" ? { release: "v4" } : undefined;

describe("verifyChain", () => {
	it("passes a healthy chain", async () => {
		const result = await verifyChain(descriptor, fakeClient({}), fakeRelease);
		expect(result.failures).toEqual([]);
		expect(result.factoryRelease).toBe("v4");
		expect(result.implementationAddress).toBe(IMPLEMENTATION);
		expect(result.probeAddress).toBeTruthy();
	});

	it("an endpoint reporting a different chain id is FATAL (MC-49)", async () => {
		const result = await verifyChain(
			descriptor,
			fakeClient({ chainId: 31338 }),
			fakeRelease,
		);
		expect(result.failures).toEqual([
			{ kind: "chain-id-mismatch", declared: 31337, reported: 31338 },
		]);
		expect(result.failures.every(isFatalFailure)).toBe(true);
	});

	it("an unreachable endpoint is NOT fatal — the deployment starts and retries (MC-54, MC-92)", async () => {
		const result = await verifyChain(
			descriptor,
			fakeClient({ chainId: new Error("connect ECONNREFUSED") }),
			fakeRelease,
		);
		expect(result.reachable).toBe(false);
		expect(result.failures).toHaveLength(1);
		expect(isFatalFailure(result.failures[0])).toBe(false);
	});

	it("admits release code at any factory address — no address is compared with a constant", async () => {
		const elsewhere = {
			...descriptor,
			factory: "0x3451C87749FE28Af2995f644aBc8d5B1c61A6191" as `0x${string}`,
		};
		const result = await verifyChain(elsewhere, fakeClient({}), fakeRelease);
		expect(result.failures).toEqual([]);
	});

	it("a factory cloning another implementation than the chain's is FATAL, showing both", async () => {
		const result = await verifyChain(
			descriptor,
			fakeClient({
				implementation: "0x9999999999999999999999999999999999999999",
			}),
			fakeRelease,
		);
		expect(result.failures).toEqual([
			{
				kind: "implementation-mismatch",
				expected: IMPLEMENTATION,
				found: "0x9999999999999999999999999999999999999999",
			},
		]);
		expect(result.failures.every(isFatalFailure)).toBe(true);
	});

	it("without a registered implementation, the factory's own is still checked for release code", async () => {
		const { implementation: _none, ...unregistered } = descriptor;
		const result = await verifyChain(
			unregistered,
			fakeClient({ code: { [IMPLEMENTATION.toLowerCase()]: "0xdead" } }),
			fakeRelease,
		);
		expect(result.failures).toEqual([
			{
				kind: "code-not-release",
				contract: "implementation",
				address: IMPLEMENTATION,
				codehash: keccak256("0xdead"),
			},
		]);
		expect(result.implementationUnchecked).toBe(true);
	});

	it("checks release code at the address it was read from (a UUPS __self must be that address)", async () => {
		const seen: string[] = [];
		await verifyChain(descriptor, fakeClient({}), (contract, code, address) => {
			seen.push(`${contract}@${address.toLowerCase()}`);
			return fakeRelease(contract, code);
		});
		expect(seen).toContain(`GianoSmartWallet@${IMPLEMENTATION.toLowerCase()}`);
	});

	it("a factory running code no release has is FATAL (an address does not prove code)", async () => {
		const result = await verifyChain(
			descriptor,
			fakeClient({ code: { [FACTORY.toLowerCase()]: "0xdead" } }),
			fakeRelease,
		);
		expect(result.failures).toContainEqual({
			kind: "code-not-release",
			contract: "factory",
			address: FACTORY,
			codehash: keccak256("0xdead"),
		});
		expect(result.failures.every(isFatalFailure)).toBe(true);
	});

	it("a paymaster proxy pointing at code no paymaster release has is FATAL", async () => {
		const result = await verifyChain(
			{
				...descriptor,
				sponsorshipPaymaster: "0x4Bf0c2F63C4fA20D88B8126298fFFC64710Ece96",
			},
			fakeClient({
				code: { [PAYMASTER_IMPLEMENTATION.toLowerCase()]: "0xdead" },
			}),
			fakeRelease,
		);
		expect(result.failures).toEqual([
			{
				kind: "code-not-release",
				contract: "paymaster-implementation",
				address: PAYMASTER_IMPLEMENTATION,
				codehash: keccak256("0xdead"),
			},
		]);
	});

	it("a paymaster implementation read from Upgraded logs is a warning, not a failure", async () => {
		const sponsored = {
			...descriptor,
			sponsorshipPaymaster:
				"0x4Bf0c2F63C4fA20D88B8126298fFFC64710Ece96" as `0x${string}`,
		};
		const fromSlot = await verifyChain(sponsored, fakeClient({}), fakeRelease);
		expect(fromSlot.paymasterImplementationUnverified).toBeUndefined();

		// An RPC that refuses eth_getStorageAt (Silent Data): the latest Upgraded event instead.
		const refusing = {
			...fakeClient({}),
			async getStorageAt() {
				throw new Error("JSON RPC method not whitelisted");
			},
			async getBlockNumber() {
				return 3n;
			},
			async request() {
				return [
					{
						blockNumber: "0x1",
						topics: [
							"0x",
							`0x${PAYMASTER_IMPLEMENTATION.slice(2).padStart(64, "0")}`,
						],
					},
				];
			},
		} as unknown as PublicClient;
		const fromLogs = await verifyChain(sponsored, refusing, fakeRelease);
		expect(fromLogs.failures).toEqual([]);
		expect(fromLogs.paymasterImplementationUnverified).toBe(true);
	});

	/** A client that refuses eth_getStorageAt; the only Upgraded event is at `upgradedAt`. */
	function refusingStorage(
		head: bigint,
		upgradedAt: bigint,
		ranges: [bigint, bigint][],
	): PublicClient {
		return {
			...fakeClient({}),
			async getStorageAt() {
				throw new Error("JSON RPC method not whitelisted");
			},
			async getBlockNumber() {
				return head;
			},
			async request({
				params: [{ fromBlock, toBlock }],
			}: {
				params: [{ fromBlock: string; toBlock: string }];
			}) {
				const range: [bigint, bigint] = [BigInt(fromBlock), BigInt(toBlock)];
				ranges.push(range);
				return range[0] <= upgradedAt && upgradedAt <= range[1]
					? [
							{
								blockNumber: `0x${upgradedAt.toString(16)}`,
								topics: [
									"0x",
									`0x${PAYMASTER_IMPLEMENTATION.slice(2).padStart(64, "0")}`,
								],
							},
						]
					: [];
			},
		} as unknown as PublicClient;
	}
	const sponsored = {
		...descriptor,
		sponsorshipPaymaster:
			"0x4Bf0c2F63C4fA20D88B8126298fFFC64710Ece96" as `0x${string}`,
	};

	it("one check sends a bounded number of log requests, and the next check continues the search", async () => {
		// The only Upgraded event is far back: more than one check's requests away from the head.
		const ranges: [bigint, bigint][] = [];
		const refusing = refusingStorage(1_500_000n, 1_000n, ranges);

		const first = await verifyChain(sponsored, refusing, fakeRelease);
		expect(ranges).toHaveLength(PAYMASTER_LOG_REQUESTS_PER_CHECK);
		// Not found within the limit: the chain starts unavailable, which is not fatal. Every request
		// was answered, so the failure says the search is incomplete, not that the RPC is unreachable.
		expect(first.failures).toEqual([
			{
				kind: "paymaster-implementation-unresolved",
				paymaster: sponsored.sponsorshipPaymaster,
			},
		]);
		expect(first.failures.every((failure) => !isFatalFailure(failure))).toBe(
			true,
		);

		// The next check, through the same client, continues below where the first one stopped.
		const lowest = ranges.at(-1)?.[0] ?? 0n;
		ranges.length = 0;
		const second = await verifyChain(sponsored, refusing, fakeRelease);
		expect(second.failures).toEqual([]);
		expect(second.paymasterImplementationUnverified).toBe(true);
		expect(ranges.some(([from, to]) => to < lowest && from <= 1_000n)).toBe(
			true,
		);
	});

	it("the check at boot sends fewer log requests, and the background check continues the search", async () => {
		const ranges: [bigint, bigint][] = [];
		const refusing = refusingStorage(500_000n, 1_000n, ranges);

		const boot = await verifyChain(sponsored, refusing, fakeRelease, {
			logRequests: PAYMASTER_LOG_REQUESTS_AT_BOOT,
		});
		expect(ranges).toHaveLength(PAYMASTER_LOG_REQUESTS_AT_BOOT);
		expect(boot.failures.map((failure) => failure.kind)).toEqual([
			"paymaster-implementation-unresolved",
		]);

		// The background probe's check uses the default limit and finds the event.
		ranges.length = 0;
		const probe = await verifyChain(sponsored, refusing, fakeRelease);
		expect(probe.failures).toEqual([]);
		expect(ranges.length).toBeLessThanOrEqual(PAYMASTER_LOG_REQUESTS_PER_CHECK);
	});

	it("the log search starts at the paymaster's deployment block when the chain has it", async () => {
		const ranges: [bigint, bigint][] = [];
		// The deployment is 1,000 blocks back from a head of 1,500,000: one request reaches it.
		const refusing = refusingStorage(1_500_000n, 1_499_000n, ranges);
		const result = await verifyChain(
			{ ...sponsored, sponsorshipPaymasterDeployBlock: 1_499_000n },
			refusing,
			fakeRelease,
			{ logRequests: PAYMASTER_LOG_REQUESTS_AT_BOOT },
		);
		expect(result.failures).toEqual([]);
		expect(ranges).toEqual([[1_499_000n, 1_500_000n]]);
	});

	it("a failed log request is reported as unreachable, not as an incomplete search", async () => {
		const failing = {
			...refusingStorage(1_500_000n, 1_000n, []),
			async request() {
				throw new Error("HTTP request failed. Status: 503");
			},
		} as unknown as PublicClient;
		const result = await verifyChain(sponsored, failing, fakeRelease);
		expect(result.failures.map((failure) => failure.kind)).toEqual([
			"unreachable",
		]);
	});

	it("a paymaster initialised with another EntryPoint is FATAL", async () => {
		const paymaster = "0x4Bf0c2F63C4fA20D88B8126298fFFC64710Ece96";
		const v07 = "0x0000000071727De22E5E9d8BAf0edAc6f37da032";
		const result = await verifyChain(
			{ ...descriptor, sponsorshipPaymaster: paymaster },
			fakeClient({ entryPointAt: { [paymaster.toLowerCase()]: v07 } }),
			fakeRelease,
		);
		expect(result.failures).toEqual([
			{
				kind: "paymaster-entrypoint-mismatch",
				paymaster,
				expected: descriptor.entryPoint,
				found: v07,
			},
		]);
		expect(result.failures.every(isFatalFailure)).toBe(true);
	});

	it("a paymaster on a release that verifies an older authorisation struct is FATAL", async () => {
		const paymaster = "0x4Bf0c2F63C4fA20D88B8126298fFFC64710Ece96";
		const beforeInitCode = (contract: ReleaseContractName, code: string) =>
			code === "0xabcd"
				? { release: contract === "GianoPaymaster" ? "v3" : "v4" }
				: undefined;
		const result = await verifyChain(
			{ ...descriptor, sponsorshipPaymaster: paymaster },
			fakeClient({}),
			beforeInitCode,
		);
		expect(result.failures).toEqual([
			{
				kind: "paymaster-release-unsupported",
				paymaster,
				implementation: PAYMASTER_IMPLEMENTATION,
				release: "v3",
			},
		]);
		expect(result.failures.every(isFatalFailure)).toBe(true);
		expect(describeFailure(31337, result.failures[0])).toMatch(
			/runs release v3 .* upgrade the paymaster to release v4 or later/,
		);
	});

	it("two chains with different paymaster addresses are both admitted", async () => {
		const probes = new Map<number, string>();
		for (const [chainId, paymaster] of [
			[8453, "0x1111111111111111111111111111111111111111"],
			[10, "0x2222222222222222222222222222222222222222"],
		] as const) {
			const result = await verifyChain(
				{ ...descriptor, chainId, sponsorshipPaymaster: paymaster },
				fakeClient({ chainId }),
				fakeRelease,
			);
			expect(result.failures).toEqual([]);
			expect(result.paymasterPresent).toBe(true);
			probes.set(chainId, result.probeAddress as string);
		}
		expect(probeDivergence(probes)).toBeNull();
	});

	it("served chains whose factories derive different probe addresses refuse start-up, naming both (MC-22)", async () => {
		const probes = new Map<number, string>();
		for (const [chainId, probeAddress] of [
			[8453, "0x00000000000000000000000000000000000abcde"],
			[10, "0x00000000000000000000000000000000000fffff"],
		] as const) {
			const result = await verifyChain(
				{ ...descriptor, chainId },
				fakeClient({ chainId, probeAddress }),
				fakeRelease,
			);
			probes.set(chainId, result.probeAddress as string);
		}
		const refusal = probeDivergence(probes);
		expect(refusal).toMatch(/address-identity violation/);
		expect(refusal).toContain(
			"chain 8453 → 0x00000000000000000000000000000000000abcde",
		);
		expect(refusal).toContain(
			"chain 10 → 0x00000000000000000000000000000000000fffff",
		);
	});

	it("a chain recovering after boot must derive the served chains' probe address (MC-22)", () => {
		const served = new Map([
			[8453, "0x00000000000000000000000000000000000abcde"],
		]);
		expect(
			recoveryDivergence(
				served,
				10,
				"0x00000000000000000000000000000000000ABCDE",
			),
		).toBeNull();
		const refusal = recoveryDivergence(
			served,
			10,
			"0x00000000000000000000000000000000000fffff",
		);
		expect(refusal).toContain(
			"chain 8453 → 0x00000000000000000000000000000000000abcde",
		);
		expect(refusal).toContain(
			"chain 10 → 0x00000000000000000000000000000000000fffff",
		);
		// The first chain admitted sets the reference for the rest.
		expect(
			recoveryDivergence(
				new Map(),
				10,
				"0x00000000000000000000000000000000000fffff",
			),
		).toBeNull();
	});

	it("a recovering chain is also compared with the probe it was admitted with, even alone", () => {
		const admitted = new Map([
			[10, "0x00000000000000000000000000000000000abcde"],
		]);
		expect(
			recoveryDivergence(
				admitted,
				10,
				"0x00000000000000000000000000000000000ABCDE",
			),
		).toBeNull();
		// Its RPC now serves a factory deriving another address: its wallets keep the old ones.
		expect(
			recoveryDivergence(
				admitted,
				10,
				"0x00000000000000000000000000000000000fffff",
			),
		).toContain(
			"chain 10 now derives 0x00000000000000000000000000000000000fffff for the probe owner, but it was admitted deriving 0x00000000000000000000000000000000000abcde",
		);
	});

	it("a recovering chain whose verification aborts part-way is not admitted", async () => {
		const healthy = await verifyChain(descriptor, fakeClient({}), fakeRelease);
		expect(recoveryVerified(healthy)).toBe(true);

		// Reachable, but the probe read times out after the structural reads began.
		const timingOut = fakeClient({});
		const readContract = timingOut.readContract.bind(timingOut);
		timingOut.readContract = (async (args: { functionName: string }) => {
			if (args.functionName === "getAddress")
				throw new Error("request timed out");
			return readContract(args as never);
		}) as typeof timingOut.readContract;
		const aborted = await verifyChain(descriptor, timingOut, fakeRelease);
		expect(aborted.reachable).toBe(true);
		expect(aborted.failures.filter(isFatalFailure)).toEqual([]);
		expect(aborted.probeAddress).toBeUndefined();
		expect(recoveryVerified(aborted)).toBe(false);
	});

	it("a missing EntryPoint is FATAL (MC-141)", async () => {
		const result = await verifyChain(
			descriptor,
			fakeClient({ code: { [descriptor.entryPoint.toLowerCase()]: "0x" } }),
			fakeRelease,
		);
		expect(
			result.failures.some((failure) => failure.kind === "entrypoint-missing"),
		).toBe(true);
	});

	it("an EntryPoint other than v0.9 is FATAL — every hash Giano computes is a v0.9 hash", async () => {
		const v07 = "0x0000000071727De22E5E9d8BAf0edAc6f37da032" as const;
		const result = await verifyChain(
			{ ...descriptor, entryPoint: v07 },
			fakeClient({ code: { [v07.toLowerCase()]: "0x6001" } }),
			fakeRelease,
		);
		expect(result.failures).toContainEqual({
			kind: "entrypoint-not-canonical",
			address: v07,
			reason: "address",
		});
		expect(result.failures.every(isFatalFailure)).toBe(true);
	});

	it("non-canonical code at the v0.9 EntryPoint address is FATAL", async () => {
		const result = await verifyChain(
			descriptor,
			fakeClient({
				code: { [descriptor.entryPoint.toLowerCase()]: "0x6001" },
			}),
			fakeRelease,
		);
		expect(result.failures).toEqual([
			{
				kind: "entrypoint-not-canonical",
				address: descriptor.entryPoint,
				reason: "code",
			},
		]);
	});

	it("an earlier release's implementation, bound to another EntryPoint, is FATAL", async () => {
		const v07 = "0x0000000071727De22E5E9d8BAf0edAc6f37da032";
		const result = await verifyChain(
			descriptor,
			fakeClient({ boundEntryPoint: v07 }),
			fakeRelease,
		);
		expect(result.failures).toEqual([
			{
				kind: "implementation-entrypoint-mismatch",
				implementation: IMPLEMENTATION,
				expected: descriptor.entryPoint,
				found: v07,
			},
		]);
	});
});

// ── The relay against a TWO-chain registry (testcontainers) ─────────────────────

describe("two-chain relay", () => {
	let ctx: TestContext;
	let sessionToken: string;
	let walletAddress: string;

	const CHAIN_A_BUNDLER = "http://bundler-a.test";
	const CHAIN_B_BUNDLER = "http://bundler-b.test";

	beforeAll(async () => {
		ctx = await startTestStack({
			GIANO_CHAINS: JSON.stringify([
				{
					chainId: 31337,
					name: "Devnet A",
					// both point at the same mock RPC; the mock answers eth_chainId 0x7a69 (31337),
					// which only chain A declares — chain B is left structurally unverified here
					// because buildApp does not verify (index.ts does), and the relay path is what
					// this suite exercises
					rpcUrl: "http://rpc-a.invalid",
					entryPoint: "0x433709009B8330FDa32311DF1C2AFA402eD8D009",
					walletApi: {
						bundlerUrl: CHAIN_A_BUNDLER,
						factory: "0x2222222222222222222222222222222222222222",
					},
				},
				{
					chainId: 31338,
					name: "Devnet B",
					rpcUrl: "http://rpc-b.invalid",
					entryPoint: "0x433709009B8330FDa32311DF1C2AFA402eD8D009",
					walletApi: {
						bundlerUrl: CHAIN_B_BUNDLER,
						factory: "0x2222222222222222222222222222222222222222",
					},
				},
			]),
		});
		// point chain A's read path at the live mock RPC so registration derives an address
		// (the registry holds per-chain clients built from the descriptor URLs, so instead we
		// register through the sole ready path: patch the descriptor before first use)
		const chainA = ctx.app.chains.get(31337);
		(chainA as { publicClient: unknown }).publicClient = (
			await import("viem")
		).createPublicClient({
			transport: (await import("viem")).http(ctx.rpc.url),
		});

		const body = await ceremonyHelpers(() => ctx).register("multichain-user");
		sessionToken = body.session.token;
		walletAddress = body.walletAddress;
	}, 120_000);

	afterAll(async () => {
		if (ctx) await stopTestStack(ctx);
	});

	const makeOp = (nonce: number) => ({
		sender: walletAddress,
		nonce: `0x${nonce.toString(16)}`,
		callData: "0x",
		callGasLimit: "0x30000",
		verificationGasLimit: "0x30000",
		preVerificationGas: "0x10000",
		maxFeePerGas: "0x3b9aca00",
		maxPriorityFeePerGas: "0x3b9aca00",
		signature: "0x1234",
	});

	it("routes each operation to ITS chain's bundler, and changing the chain changes the endpoint (MC-113, MC-58)", async () => {
		const onA = await sendUserOperation(ctx.app, sessionToken, makeOp(1), {
			chainId: 31337,
		});
		expect(onA.error).toBeUndefined();
		const onB = await sendUserOperation(ctx.app, sessionToken, makeOp(1), {
			chainId: 31338,
		});
		expect(onB.error).toBeUndefined();

		const sends = ctx.bundlerCalls.filter(
			(call) => call.method === "eth_sendUserOperation",
		);
		expect(sends.map((call) => call.url)).toEqual([
			CHAIN_A_BUNDLER,
			CHAIN_B_BUNDLER,
		]);

		// The SAME operation on two chains has two different hashes: the hash commits to the
		// resolved chain (MC-57), so a submission cannot be replayed across chains.
		const hashA = onA.hash;
		const hashB = onB.hash;
		expect(hashA).toMatch(/^0x[0-9a-f]{64}$/);
		expect(hashB).toMatch(/^0x[0-9a-f]{64}$/);
		expect(hashA).not.toBe(hashB);

		// The audit trail answers "which chain did this go to" directly (MC-59).
		const rowB = await ctx.app.inject({
			method: "GET",
			url: `/v1/userops/${hashB}`,
			headers: { authorization: `Bearer ${sessionToken}` },
		});
		expect((rowB.json() as { chainId: number }).chainId).toBe(31338);
	});

	it("refuses a request that names no chain, with the served list (MC-53)", async () => {
		const res = await ctx.app.inject({
			method: "GET",
			url: "/v1/tx-mappings",
			headers: { origin: TENANT_A.walletOrigin },
		});
		expect(res.statusCode).toBe(400);
		expect(res.json()).toMatchObject({
			error: "chain-required",
			servedChainIds: [31337, 31338],
		});
	});

	it("does not read the chain from a body: the path alone names it", async () => {
		// `chainId` in the body and an ERC-7677-style `params[2]` both name chain B; the path names A.
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/bundler/31337",
			headers: { authorization: `Bearer ${sessionToken}` },
			payload: {
				jsonrpc: "2.0",
				id: 1,
				method: "eth_chainId",
				params: [{}, "0x0", "0x7a6a"],
				chainId: 31338,
			},
		});
		expect(res.json()).toMatchObject({ result: "0x7a69" });
	});

	it("refuses an unserved chain with the served list (MC-52)", async () => {
		const res = await sendUserOperation(ctx.app, sessionToken, makeOp(3), {
			chainId: 10,
		});
		expect(res.status).toBe(400);
		expect(res.body).toMatchObject({
			error: "unsupported-chain",
			servedChainIds: [31337, 31338],
		});
	});

	it("the JSON-RPC bundler relay routes by the chain in its PATH, to that chain's bundler (MC-58)", async () => {
		const entryPoint = "0x433709009B8330FDa32311DF1C2AFA402eD8D009";
		const relay = (url: string, method: string, params: unknown[] = []) =>
			ctx.app.inject({
				method: "POST",
				url,
				headers: { authorization: `Bearer ${sessionToken}` },
				payload: { jsonrpc: "2.0", id: 1, method, params },
			});

		const onA = await relay("/v1/bundler/31337", "eth_sendUserOperation", [
			makeOp(4),
			entryPoint,
		]);
		const onB = await relay("/v1/bundler/31338", "eth_sendUserOperation", [
			makeOp(4),
			entryPoint,
		]);
		const hashA = (onA.json() as { result: string }).result;
		const hashB = (onB.json() as { result: string }).result;
		expect(hashA).toMatch(/^0x[0-9a-f]{64}$/);
		expect(hashA).not.toBe(hashB); // the hash commits to the chain (MC-57)

		const sends = ctx.bundlerCalls
			.filter((call) => call.method === "eth_sendUserOperation")
			.slice(-2);
		expect(sends.map((call) => call.url)).toEqual([
			CHAIN_A_BUNDLER,
			CHAIN_B_BUNDLER,
		]);

		// the locally-answered methods answer for the chain in the path, too
		expect(
			(await relay("/v1/bundler/31338", "eth_chainId")).json(),
		).toMatchObject({ result: "0x7a6a" });

		// and there is no relay URL that names no chain (MC-53)
		expect((await relay("/v1/bundler", "eth_chainId")).statusCode).toBe(404);

		// the read relay routes the same way, tenant-bound by Origin
		const read = await ctx.app.inject({
			method: "POST",
			url: "/v1/rpc/31338",
			headers: { origin: TENANT_A.walletOrigin },
			payload: { jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] },
		});
		expect(read.json()).toMatchObject({ result: "0x7a6a" });
	});

	it("reports both chains on /v1/version, with no privileged one (MC-56)", async () => {
		const res = await ctx.app.inject({ method: "GET", url: "/v1/version" });
		const body = res.json() as {
			chainId: number | null;
			chains: Array<{ chainId: number }>;
		};
		expect(body.chainId).toBeNull();
		expect(body.chains.map((chain) => chain.chainId)).toEqual([31337, 31338]);
	});

	it("reports the release version the SDK packages carry on /v1/version", async () => {
		// A dApp's preflight warns when its connector is ahead of this. Reporting anything but the
		// shared release version made every SDK look ahead of the api.
		const res = await ctx.app.inject({ method: "GET", url: "/v1/version" });
		expect((res.json() as { version: string }).version).toBe(
			connectorPackage.version,
		);
	});
});

// ── chain type: decided once per chain (G44) ─────────────────────────────────────

describe("chainTypeOnce", () => {
	const ORACLE_CODE = "0x6080";

	function oracle(code: string | Error) {
		let reads = 0;
		return {
			client: {
				async getCode() {
					reads++;
					if (code instanceof Error) throw code;
					return code as `0x${string}`;
				},
			},
			reads: () => reads,
		};
	}

	it("reads the GasPriceOracle once, however many times it is asked", async () => {
		const { client, reads } = oracle(ORACLE_CODE);
		const chainType = chainTypeOnce(client, "auto");
		expect(await chainType()).toBe("op-stack");
		expect(await Promise.all([chainType(), chainType()])).toEqual([
			"op-stack",
			"op-stack",
		]);
		expect(reads()).toBe(1);
	});

	it("reads nothing when the chain type is configured", async () => {
		const { client, reads } = oracle(ORACLE_CODE);
		expect(await chainTypeOnce(client, "default")()).toBe("default");
		expect(reads()).toBe(0);
	});

	it("does not keep a failed read", async () => {
		const failing = oracle(new Error("rpc down"));
		const chainType = chainTypeOnce(failing.client, undefined);
		await expect(chainType()).rejects.toThrow("rpc down");
		await expect(chainType()).rejects.toThrow("rpc down");
		expect(failing.reads()).toBe(2);
	});
});
