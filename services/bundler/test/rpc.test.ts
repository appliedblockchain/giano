import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import type { AddressInfo } from "node:net";
import { Writable } from "node:stream";
import { pino } from "pino";
import { describe, expect, it, vi } from "vitest";
import { RpcError } from "../src/errors.js";
import { createMetrics } from "../src/metrics.js";
import type { ChainRegistry } from "../src/registry.js";
import {
	createMethods,
	createRpcServer,
	handleJsonRpc,
	type RpcContext,
} from "../src/rpc.js";

const entryPoint = "0x433709009B8330FDa32311DF1C2AFA402eD8D009";
/** The chain's own wallet factory, as the chain document resolves it (checksummed). */
const OWN_FACTORY = "0x9c01925D07527A7920031196396A9c37421715A2";
/** The busy lane took its transaction 90 s ago: the bundler reports that, by its own clock. */
const HELD_SINCE = Date.now() - 90_000;
const sent: unknown[] = [];
const context = {
	chainId: 84532,
	entryPoint,
	trustedFactories: [OWN_FACTORY],
	estimator: {
		estimate: async () => {
			throw new RpcError(
				-32521,
				"UserOperation reverted during simulation with reason: nope",
			);
		},
	},
	submitter: {
		send: async (op: unknown) => {
			sent.push(op);
			return `0x${"ab".repeat(32)}`;
		},
		executorStatus: async () => ({
			gasPrice: 1_000_000_000n,
			executors: [
				{
					address: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
					balance: 10n ** 18n,
					busy: true,
					busySince: HELD_SINCE,
					latestNonce: 41,
					pendingNonce: 42,
				},
				{
					address: "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
					balance: 0n,
					busy: false,
					busySince: undefined,
					latestNonce: 0,
					pendingNonce: 0,
				},
			],
		}),
		laneStuckAfterMs: 270_000,
	},
	lookup: { receipt: async () => null, byHash: async () => null },
	metrics: createMetrics(),
	log: pino({ level: "silent" }),
} as unknown as RpcContext;
const methods = createMethods(context);
const call = (body: unknown) => handleJsonRpc(context, methods, body);

const op = {
	sender: "0xd6120f4d7a2b48735effc7ea0731cb18b3a25a98",
	nonce: "0x0",
	callData: "0x",
	callGasLimit: "0x0",
	verificationGasLimit: "0x186a0",
	preVerificationGas: "0xc350",
	maxFeePerGas: "0x1",
	maxPriorityFeePerGas: "0x1",
	signature: "0x",
	unknownField: "dropped",
};

describe("JSON-RPC", () => {
	it("answers chain id and entry points from configuration", async () => {
		expect(
			await call({ jsonrpc: "2.0", id: 1, method: "eth_chainId" }),
		).toEqual({ jsonrpc: "2.0", id: 1, result: "0x14a34" });
		expect(
			await call({
				jsonrpc: "2.0",
				id: "a",
				method: "eth_supportedEntryPoints",
				params: [],
			}),
		).toEqual({ jsonrpc: "2.0", id: "a", result: [entryPoint] });
	});

	it("reports each executor lane for chain status, by address and never by key", async () => {
		// Pin the bundler's clock 90 s after the lane was taken, so heldSeconds is exact on any runner.
		vi.useFakeTimers({ now: HELD_SINCE + 90_000, toFake: ["Date"] });
		const response = await call({
			jsonrpc: "2.0",
			id: 7,
			method: "giano_executors",
		}).finally(() => vi.useRealTimers());
		expect(response).toEqual({
			jsonrpc: "2.0",
			id: 7,
			result: {
				gasPriceWei: "0x3b9aca00",
				laneStuckAfterSeconds: "0x10e",
				executors: [
					{
						address: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
						balanceWei: "0xde0b6b3a7640000",
						busy: true,
						busySince: `0x${Math.floor(HELD_SINCE / 1000).toString(16)}`,
						heldSeconds: "0x5a",
						latestNonce: "0x29",
						pendingNonce: "0x2a",
					},
					{
						address: "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
						balanceWei: "0x0",
						busy: false,
						busySince: null,
						heldSeconds: null,
						latestNonce: "0x0",
						pendingNonce: "0x0",
					},
				],
			},
		});
		expect(JSON.stringify(response)).not.toMatch(/privateKey|[0-9a-f]{64}/i);
	});

	it("refuses unsupported 7702 and parallel-paymaster fields instead of discarding them", async () => {
		for (const key of ["authorization", "eip7702Auth", "paymasterSignature"]) {
			expect(
				await call({
					jsonrpc: "2.0",
					id: 20,
					method: "eth_sendUserOperation",
					params: [{ ...op, [key]: "0x" }, entryPoint],
				}),
			).toMatchObject({ error: { code: -32602 } });
		}
		// The v0.9 EntryPoint reads initCode starting 0x7702 as a 7702 authorization.
		expect(
			await call({
				jsonrpc: "2.0",
				id: 21,
				method: "eth_sendUserOperation",
				params: [
					{
						...op,
						factory: "0x7702000000000000000000000000000000000000",
						factoryData: "0x",
					},
					entryPoint,
				],
			}),
		).toMatchObject({ error: { code: -32602 } });
	});

	it("refuses unknown methods and malformed envelopes", async () => {
		expect(
			await call({
				jsonrpc: "2.0",
				id: 2,
				method: "eth_sendRawTransaction",
				params: [],
			}),
		).toMatchObject({ id: 2, error: { code: -32601 } });
		expect(
			await call({ jsonrpc: "2.0", id: 3, method: "constructor" }),
		).toMatchObject({ error: { code: -32601 } });
		expect(await call({ id: 4, method: "eth_chainId" })).toMatchObject({
			id: null,
			error: { code: -32600 },
		});
	});

	it("validates parameters before anything reaches the chain", async () => {
		expect(
			await call({
				jsonrpc: "2.0",
				id: 5,
				method: "eth_sendUserOperation",
				params: [{ sender: "nope" }, entryPoint],
			}),
		).toMatchObject({
			error: { code: -32602 },
		});
		expect(
			await call({
				jsonrpc: "2.0",
				id: 6,
				method: "eth_getUserOperationReceipt",
				params: ["0x12"],
			}),
		).toMatchObject({ error: { code: -32602 } });
		expect(
			await call({
				jsonrpc: "2.0",
				id: 7,
				method: "eth_estimateUserOperationGas",
				params: [op, entryPoint, {}],
			}),
		).toMatchObject({
			error: {
				code: -32602,
				message: expect.stringMatching(/state overrides/),
			},
		});
		expect(
			await call({
				jsonrpc: "2.0",
				id: 8,
				method: "eth_sendUserOperation",
				params: [op, "0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789"],
			}),
		).toMatchObject({
			error: { code: -32602, message: expect.stringMatching(/not supported/) },
		});
	});

	it("passes a 4337 error through with its code", async () => {
		expect(
			await call({
				jsonrpc: "2.0",
				id: 9,
				method: "eth_estimateUserOperationGas",
				params: [op, entryPoint],
			}),
		).toEqual({
			jsonrpc: "2.0",
			id: 9,
			error: {
				code: -32521,
				message: "UserOperation reverted during simulation with reason: nope",
			},
		});
	});

	it("hands the submitter a normalised operation", async () => {
		const result = await call({
			jsonrpc: "2.0",
			id: 10,
			method: "eth_sendUserOperation",
			params: [op, entryPoint.toLowerCase()],
		});
		expect(result).toEqual({
			jsonrpc: "2.0",
			id: 10,
			result: `0x${"ab".repeat(32)}`,
		});
		expect(sent.at(-1)).toEqual({
			sender: "0xd6120f4D7a2b48735EFFc7eA0731cB18B3a25A98",
			nonce: 0n,
			callData: "0x",
			callGasLimit: 0n,
			verificationGasLimit: 100_000n,
			preVerificationGas: 50_000n,
			maxFeePerGas: 1n,
			maxPriorityFeePerGas: 1n,
			signature: "0x",
		});
	});
});

describe("factory allowlist", () => {
	const OTHER_FACTORY = "0x00000000000000000000000000000000000fac70";
	const send = (target: typeof call, factory?: string) =>
		target({
			jsonrpc: "2.0",
			id: 30,
			method: "eth_sendUserOperation",
			params: [
				factory ? { ...op, factory, factoryData: "0x1234" } : op,
				entryPoint,
			],
		});

	it("refuses a factory that is not the chain's own before the submitter sees the operation", async () => {
		const before = sent.length;
		expect(await send(call, OTHER_FACTORY)).toEqual({
			jsonrpc: "2.0",
			id: 30,
			error: {
				code: -32602,
				message:
					"factory 0x00000000000000000000000000000000000fAc70 is not this chain's wallet factory",
			},
		});
		expect(sent.length).toBe(before);
	});

	it("accepts the chain's own factory in any letter case, and an operation with no factory", async () => {
		for (const factory of [OWN_FACTORY, OWN_FACTORY.toLowerCase(), undefined]) {
			const before = sent.length;
			expect(await send(call, factory)).toMatchObject({
				result: `0x${"ab".repeat(32)}`,
			});
			expect(sent.length).toBe(before + 1);
		}
		expect(sent.at(-2)).toMatchObject({
			factory: OWN_FACTORY,
			factoryData: "0x1234",
		});
	});

	it("refuses every deploying operation on a chain with no factory configured, as wallet-api does", async () => {
		const bare = { ...context, trustedFactories: [] } as RpcContext;
		const bareMethods = createMethods(bare);
		const bareCall = (body: unknown) => handleJsonRpc(bare, bareMethods, body);
		const before = sent.length;
		expect(await send(bareCall, OWN_FACTORY)).toMatchObject({
			error: {
				code: -32602,
				message: expect.stringContaining("is not this chain's wallet factory"),
			},
		});
		expect(sent.length).toBe(before);
		// an operation that deploys nothing is not affected
		expect(await send(bareCall)).toMatchObject({
			result: `0x${"ab".repeat(32)}`,
		});
	});

	it("leaves estimation alone: it costs no executor gas, and wallet-api binds no factory there either", async () => {
		// The stub estimator answers -32521 for anything it is asked, so that code means it was reached.
		expect(
			await call({
				jsonrpc: "2.0",
				id: 31,
				method: "eth_estimateUserOperationGas",
				params: [
					{ ...op, factory: OTHER_FACTORY, factoryData: "0x" },
					entryPoint,
				],
			}),
		).toMatchObject({ error: { code: -32521 } });
	});
});

describe("bearer token (BUNDLER_AUTH_TOKEN)", () => {
	// Made at run time: a literal here reads as a committed secret to the secret scan.
	const TOKEN = `Tk-${randomBytes(24).toString("hex")}`;
	const records: Array<Record<string, unknown>> = [];
	const services = {
		chainId: 84532,
		chainType: "default",
		entryPoint,
		estimator: context.estimator,
		submitter: {
			...context.submitter,
			executors: ["0x70997970C51812dc3A010C7d01b50e0d17dc79C8"],
			pending: () => 0,
		},
		lookup: context.lookup,
	};
	const registry = {
		servedChainIds: () => [84532],
		get: (chainId: number) => (chainId === 84532 ? entry : undefined),
		all: () => [entry],
	} as unknown as ChainRegistry;
	const entry = {
		config: {
			chainId: 84532,
			name: "Base Sepolia",
			entryPoint,
			trustedFactories: [OWN_FACTORY],
		},
		status: "ready",
		services,
	};

	const serve = async (authToken?: string) => {
		const metrics = createMetrics();
		const stream = new Writable({
			write(chunk, _encoding, done) {
				records.push(JSON.parse(String(chunk)));
				done();
			},
		});
		const server = createRpcServer({
			registry,
			metrics,
			log: pino({ level: "info" }, stream),
			authToken,
		});
		await new Promise<void>((resolve) =>
			server.listen(0, "127.0.0.1", resolve),
		);
		const { port } = server.address() as AddressInfo;
		return {
			base: `http://127.0.0.1:${port}`,
			metrics,
			close: () =>
				new Promise<void>((resolve) => server.close(() => resolve())),
		};
	};
	const post = (base: string, body: unknown, authorization?: string) =>
		fetch(`${base}/84532`, {
			method: "POST",
			headers: {
				"content-type": "application/json",
				...(authorization === undefined ? {} : { authorization }),
			},
			body: JSON.stringify(body),
		});
	const chainId = { jsonrpc: "2.0", id: 1, method: "eth_chainId" };
	const sendOp = {
		jsonrpc: "2.0",
		id: 2,
		method: "eth_sendUserOperation",
		params: [op, entryPoint],
	};

	it("refuses a request with no token, a wrong one or another scheme: 401, a fixed body, nothing run", async () => {
		const server = await serve(TOKEN);
		records.length = 0;
		try {
			const before = sent.length;
			for (const authorization of [
				undefined,
				"",
				"Bearer",
				"Bearer ",
				`Bearer ${TOKEN}x`,
				`Bearer ${TOKEN.slice(0, -1)}`,
				`Bearer ${TOKEN.toUpperCase()}`,
				`Basic ${TOKEN}`,
				TOKEN,
				`Bearer ${TOKEN} extra`,
			]) {
				for (const body of [sendOp, chainId, [chainId, sendOp]]) {
					const response = await post(server.base, body, authorization);
					expect(response.status).toBe(401);
					expect(response.headers.get("www-authenticate")).toBe("Bearer");
					expect(await response.text()).toBe('{"error":"unauthorized"}');
				}
			}
			// no method ran, and the submitter saw nothing
			expect(sent.length).toBe(before);
			const exposition = await server.metrics.registry.metrics();
			expect(exposition).toContain(
				"giano_bundler_unauthorized_requests_total 30",
			);
			expect(exposition).not.toContain("giano_bundler_rpc_requests_total{");
			// neither the configured token nor anything a caller presented reaches the log or a label
			const logged = JSON.stringify(records);
			expect(logged).toContain("missing or wrong bearer token");
			expect(records.length).toBe(1);
			for (const text of [logged, exposition]) {
				expect(text).not.toContain(TOKEN);
				expect(text).not.toContain(TOKEN.slice(0, -1));
				expect(text).not.toContain(TOKEN.toUpperCase());
				expect(text.toLowerCase()).not.toContain("basic ");
			}
		} finally {
			await server.close();
		}
	});

	it("asks for the token before it says anything about the path or the method", async () => {
		const server = await serve(TOKEN);
		try {
			for (const [method, path] of [
				["POST", "/1"],
				["POST", "/nowhere"],
				["PUT", "/84532"],
				["GET", "/84532"],
				["DELETE", "/health"],
				["POST", "/health"],
				["POST", "/metrics"],
			]) {
				const response = await fetch(`${server.base}${path}`, { method });
				expect(response.status, `${method} ${path}`).toBe(401);
				expect(await response.text()).toBe('{"error":"unauthorized"}');
			}
		} finally {
			await server.close();
		}
	});

	it("serves a request that carries the token, a batch included", async () => {
		const server = await serve(TOKEN);
		try {
			const before = sent.length;
			for (const authorization of [`Bearer ${TOKEN}`, `bearer ${TOKEN}`]) {
				const response = await post(server.base, chainId, authorization);
				expect(response.status).toBe(200);
				expect(await response.json()).toEqual({
					jsonrpc: "2.0",
					id: 1,
					result: "0x14a34",
				});
			}
			const batch = await post(
				server.base,
				[chainId, sendOp],
				`Bearer ${TOKEN}`,
			);
			expect(batch.status).toBe(200);
			expect(await batch.json()).toEqual([
				{ jsonrpc: "2.0", id: 1, result: "0x14a34" },
				{ jsonrpc: "2.0", id: 2, result: `0x${"ab".repeat(32)}` },
			]);
			expect(sent.length).toBe(before + 1);
			expect(await server.metrics.registry.metrics()).toContain(
				"giano_bundler_unauthorized_requests_total 0",
			);
		} finally {
			await server.close();
		}
	});

	it("keeps GET /health and GET /metrics open: probes and scrapers hold no token", async () => {
		const server = await serve(TOKEN);
		try {
			const health = await fetch(`${server.base}/health`);
			expect(health.status).toBe(200);
			expect(await health.json()).toMatchObject({
				status: "ok",
				chains: [{ chainId: 84532, status: "ready" }],
			});
			const metrics = await fetch(`${server.base}/metrics`);
			expect(metrics.status).toBe(200);
			expect(await metrics.text()).toContain("giano_bundler_");
		} finally {
			await server.close();
		}
	});

	it("without a token configured, serves every caller as before, whatever header it sends", async () => {
		const server = await serve();
		try {
			for (const authorization of [undefined, "Bearer anything", "junk"]) {
				const response = await post(server.base, chainId, authorization);
				expect(response.status).toBe(200);
				expect(await response.json()).toMatchObject({ result: "0x14a34" });
			}
			const batch = await post(server.base, [chainId, chainId]);
			expect(await batch.json()).toHaveLength(2);
			expect((await fetch(`${server.base}/health`)).status).toBe(200);
			expect(
				(await fetch(`${server.base}/84532`, { method: "PUT" })).status,
			).toBe(405);
			expect(await server.metrics.registry.metrics()).toContain(
				"giano_bundler_unauthorized_requests_total 0",
			);
		} finally {
			await server.close();
		}
	});
});

describe("generated simulation code", () => {
	it("matches the pinned @account-abstraction/contracts artifacts", () => {
		execFileSync("node", ["scripts/generate-simulations.mjs", "--check"], {
			cwd: new URL("..", import.meta.url),
		});
	});
});
