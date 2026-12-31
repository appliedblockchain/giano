import { randomBytes } from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.js";
import { createBundlerService } from "../src/services/bundler.js";
import { buildChainRegistry } from "../src/services/chains.js";
import { createNodeRpcService } from "../src/services/node-rpc.js";
import type { UpstreamLimits } from "../src/services/upstream-fetch.js";

/**
 * BUNDLER_AUTH_TOKEN: when set, every call wallet-api makes to a bundler carries it as a bearer
 * token, and nothing else does. When unset, no Authorization header is sent at all.
 */

// Made at run time: a literal here reads as a committed secret to the secret scan.
const TOKEN = `Tk-${randomBytes(24).toString("hex")}`;
const ENTRY_POINT = "0x433709009B8330FDa32311DF1C2AFA402eD8D009";
const FACTORY = "0x9c01925D07527A7920031196396A9c37421715A2";
const HASH = `0x${"ab".repeat(32)}`;
const LIMITS: UpstreamLimits = { timeoutMs: 2_000, maxBytes: 64 * 1024 };

type Seen = { url: string; method: string; authorization: string | null };

/** A fetch that answers every JSON-RPC call and records the Authorization header it was given. */
function recordingFetch() {
	const seen: Seen[] = [];
	const fetchImpl: typeof fetch = async (url, init) => {
		const { id, method } = JSON.parse(String(init?.body)) as {
			id: number;
			method: string;
		};
		seen.push({
			url: String(url),
			method,
			authorization: new Headers(init?.headers).get("authorization"),
		});
		return new Response(JSON.stringify({ jsonrpc: "2.0", id, result: null }), {
			headers: { "content-type": "application/json" },
		});
	};
	return { fetchImpl, seen };
}

/** Every call the bundler client can make: the relay's, the receipt lookups' and the status probes'. */
async function callEverything(
	bundler: ReturnType<typeof createBundlerService>,
) {
	await bundler.sendUserOperation({});
	await bundler.estimateUserOperationGas({});
	await bundler.getUserOperationReceipt(HASH);
	await bundler.getUserOperationByHash(HASH);
	await bundler.supportedEntryPoints();
	await bundler.executors(AbortSignal.timeout(2_000));
}
const METHODS = [
	"eth_sendUserOperation",
	"eth_estimateUserOperationGas",
	"eth_getUserOperationReceipt",
	"eth_getUserOperationByHash",
	"eth_supportedEntryPoints",
	"giano_executors",
];

describe("bundler client: the bearer token", () => {
	it("sends the token with every call when one is configured", async () => {
		const { fetchImpl, seen } = recordingFetch();
		await callEverything(
			createBundlerService("http://bundler.test/31337", ENTRY_POINT, {
				limits: LIMITS,
				sendTimeoutMs: 2_000,
				fetchImpl,
				authToken: TOKEN,
			}),
		);
		expect(seen.map((call) => call.method)).toEqual(METHODS);
		expect(seen.map((call) => call.authorization)).toEqual(
			METHODS.map(() => `Bearer ${TOKEN}`),
		);
	});

	it("sends no Authorization header when none is configured", async () => {
		const { fetchImpl, seen } = recordingFetch();
		await callEverything(
			createBundlerService("http://bundler.test/31337", ENTRY_POINT, {
				limits: LIMITS,
				sendTimeoutMs: 2_000,
				fetchImpl,
			}),
		);
		expect(seen.map((call) => call.method)).toEqual(METHODS);
		expect(seen.map((call) => call.authorization)).toEqual(
			METHODS.map(() => null),
		);
	});

	it("never sends it to a chain's node", async () => {
		const { fetchImpl, seen } = recordingFetch();
		await createNodeRpcService("http://node.test", {
			limits: LIMITS,
			fetchImpl,
		}).call("eth_blockNumber", []);
		expect(seen).toEqual([
			{
				url: "http://node.test",
				method: "eth_blockNumber",
				authorization: null,
			},
		]);
	});

	it("reports a bundler that refuses the token by its status alone, never with the token", async () => {
		// A real server answering as giano-bundler does to a wrong or missing token.
		const server = http.createServer((request, response) => {
			request.resume();
			response.writeHead(401, {
				"content-type": "application/json",
				"www-authenticate": "Bearer",
			});
			response.end('{"error":"unauthorized"}');
		});
		await new Promise<void>((resolve) =>
			server.listen(0, "127.0.0.1", resolve),
		);
		try {
			const { port } = server.address() as AddressInfo;
			const bundler = createBundlerService(
				`http://127.0.0.1:${port}/31337`,
				ENTRY_POINT,
				{ limits: LIMITS, sendTimeoutMs: 2_000, authToken: TOKEN },
			);
			for (const call of [
				() => bundler.sendUserOperation({}),
				() => bundler.getUserOperationReceipt(HASH),
				() => bundler.supportedEntryPoints(),
			]) {
				const error = await call().then(
					() => undefined,
					(thrown: unknown) => thrown as Error,
				);
				expect(error?.message).toBe("Bundler HTTP 401");
				expect(
					JSON.stringify(error, Object.getOwnPropertyNames(error ?? {})),
				).not.toContain(TOKEN);
			}
		} finally {
			await new Promise<void>((resolve) => server.close(() => resolve()));
		}
	});
});

const BASE_ENV = {
	NODE_ENV: "test",
	GIANO_DEPLOYMENT_CLASS: "development",
	GIANO_ENVIRONMENT: "test",
	LOG_LEVEL: "error",
	DATABASE_URL: "postgres://u:p@localhost:5432/x",
} as NodeJS.ProcessEnv;
const SINGLE_CHAIN = {
	...BASE_ENV,
	CHAIN_ID: "31337",
	RPC_URL: "http://a:8545",
	BUNDLER_URL: "http://a:4337",
	ENTRYPOINT_ADDRESS: ENTRY_POINT,
	FACTORY_ADDRESS: FACTORY,
} as NodeJS.ProcessEnv;
const chain = (chainId: number, walletApi: Record<string, unknown> = {}) => ({
	chainId,
	name: `chain ${chainId}`,
	rpcUrl: `http://node-${chainId}:8545`,
	entryPoint: ENTRY_POINT,
	walletApi: { factory: FACTORY, ...walletApi },
});

describe("config: BUNDLER_AUTH_TOKEN", () => {
	it("is optional, and an empty value is unset", () => {
		expect(loadConfig(SINGLE_CHAIN).BUNDLER_AUTH_TOKEN).toBeUndefined();
		expect(
			loadConfig({ ...SINGLE_CHAIN, BUNDLER_AUTH_TOKEN: "" })
				.BUNDLER_AUTH_TOKEN,
		).toBeUndefined();
		expect(
			loadConfig({ ...SINGLE_CHAIN, BUNDLER_AUTH_TOKEN: TOKEN })
				.BUNDLER_AUTH_TOKEN,
		).toBe(TOKEN);
	});

	it("refuses a value the bundler would refuse or a header could not carry, without quoting it", () => {
		for (const [token, reason] of [
			[TOKEN.slice(0, 31), /at least 32 characters/],
			[`${TOKEN.slice(0, 16)} ${TOKEN.slice(16)}`, /printable ASCII/],
			[`${TOKEN.slice(0, 16)}\n${TOKEN.slice(16)}`, /printable ASCII/],
			[`${TOKEN}é`, /printable ASCII/],
		] as const) {
			let message = "";
			try {
				loadConfig({ ...SINGLE_CHAIN, BUNDLER_AUTH_TOKEN: token });
			} catch (error) {
				message = (error as Error).message;
			}
			expect(message).toMatch(/BUNDLER_AUTH_TOKEN: /);
			expect(message).toMatch(reason);
			expect(message).not.toContain(token);
		}
	});
});

describe("chain registry: BUNDLER_AUTH_TOKEN reaches every chain's bundler", () => {
	const registryFor = (env: NodeJS.ProcessEnv, fetchImpl: typeof fetch) =>
		buildChainRegistry({
			config: loadConfig(env),
			// Neither is read without a sponsorship signer.
			db: undefined as never,
			ledger: undefined as never,
			fetchImpl,
		});
	const multiChain = {
		...BASE_ENV,
		BUNDLER_BASE_URL: "http://bundler:4337",
		GIANO_CHAINS: JSON.stringify([
			chain(31337),
			chain(31338, { bundlerUrl: "http://other-bundler:4337/31338" }),
		]),
	} as NodeJS.ProcessEnv;

	it("sends the one token to each chain's bundler URL", async () => {
		const { fetchImpl, seen } = recordingFetch();
		const registry = registryFor(
			{ ...multiChain, BUNDLER_AUTH_TOKEN: TOKEN },
			fetchImpl,
		);
		for (const entry of registry.all) await callEverything(entry.bundler);
		expect(seen).toHaveLength(2 * METHODS.length);
		expect(new Set(seen.map((call) => call.url))).toEqual(
			new Set(["http://bundler:4337/31337", "http://other-bundler:4337/31338"]),
		);
		expect(new Set(seen.map((call) => call.authorization))).toEqual(
			new Set([`Bearer ${TOKEN}`]),
		);
	});

	it("sends none when the variable is unset, as before", async () => {
		const { fetchImpl, seen } = recordingFetch();
		const registry = registryFor(multiChain, fetchImpl);
		for (const entry of registry.all) await callEverything(entry.bundler);
		expect(seen).toHaveLength(2 * METHODS.length);
		expect(new Set(seen.map((call) => call.authorization))).toEqual(
			new Set([null]),
		);
	});

	it("covers the single-chain shorthand's BUNDLER_URL too", async () => {
		const { fetchImpl, seen } = recordingFetch();
		const registry = registryFor(
			{ ...SINGLE_CHAIN, BUNDLER_AUTH_TOKEN: TOKEN },
			fetchImpl,
		);
		for (const entry of registry.all) await callEverything(entry.bundler);
		expect(seen.map((call) => [call.url, call.authorization])).toEqual(
			METHODS.map(() => ["http://a:4337", `Bearer ${TOKEN}`]),
		);
	});
});
