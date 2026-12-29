import assert from "node:assert";
import { gianoSmartWalletAbi } from "@appliedblockchain/giano-contracts";
import { encodeFunctionData } from "viem";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildApp } from "../src/app.js";
import { ceremonyHelpers } from "./helpers/ceremony.js";
import { RELAY, sendUserOperation } from "./helpers/relay.js";
import {
	ADMIN_KEY,
	createMockBundlerFetch,
	startTestStack,
	stopTestStack,
	TENANT_A,
	type TestContext,
} from "./setup.js";
import { createAuthenticator } from "./webauthn-fixtures.js";

let ctx: TestContext;

beforeAll(async () => {
	// a small receipt budget keeps the per-IP limit test short
	ctx = await startTestStack({ USEROP_RECEIPT_RATE_LIMIT_PER_MINUTE: "5" });
}, 120_000);

afterAll(async () => {
	if (ctx) await stopTestStack(ctx);
});

const { register } = ceremonyHelpers(() => ctx);

/**
 * The JSON-RPC bundler facade (POST /v1/bundler/:chainId): what a wallet origin points its
 * bundler client at instead of a bundler, and the one door a user operation is submitted
 * through: policy, audit log, rate limit and idempotency.
 */
describe("bundler relay (JSON-RPC)", () => {
	const ENTRY_POINT = "0x433709009B8330FDa32311DF1C2AFA402eD8D009";
	const target = "0x4444444444444444444444444444444444444444";
	let sessionToken: string;
	let walletAddress: string;

	const makeOp = (nonce: number, overrides: Record<string, string> = {}) => ({
		sender: walletAddress,
		nonce: `0x${nonce.toString(16)}`,
		callData: encodeFunctionData({
			abi: gianoSmartWalletAbi,
			functionName: "execute",
			args: [target, 0n, "0x"],
		}),
		callGasLimit: "0x30000",
		verificationGasLimit: "0x30000",
		preVerificationGas: "0x10000",
		maxFeePerGas: "0x3b9aca00",
		maxPriorityFeePerGas: "0x3b9aca00",
		signature: "0x1234",
		...overrides,
	});

	type RpcResult = {
		jsonrpc: "2.0";
		id: number;
		result?: unknown;
		error?: { code: number; message: string; data?: Record<string, unknown> };
	};
	const rpc = async (
		method: string,
		params: unknown[] = [],
		url = "/v1/bundler/31337",
		token = sessionToken,
	) => {
		const res = await ctx.app.inject({
			method: "POST",
			url,
			headers: token ? { authorization: `Bearer ${token}` } : {},
			payload: { jsonrpc: "2.0", id: 7, method, params },
		});
		return { status: res.statusCode, body: res.json() as RpcResult };
	};

	beforeAll(async () => {
		const registered = await register(
			"bundler-relay-user",
			createAuthenticator(),
		);
		sessionToken = registered.session.token;
		walletAddress = registered.walletAddress;
	});

	it("requires a session", async () => {
		const { status } = await rpc("eth_chainId", [], "/v1/bundler/31337", "");
		expect(status).toBe(401);
	});

	it("answers eth_chainId and eth_supportedEntryPoints from configuration, without a bundler round trip", async () => {
		const before = ctx.bundlerCalls.length;
		expect((await rpc("eth_chainId")).body).toEqual({
			jsonrpc: "2.0",
			id: 7,
			result: "0x7a69",
		});
		expect((await rpc("eth_supportedEntryPoints")).body.result).toEqual([
			ENTRY_POINT,
		]);
		expect(ctx.bundlerCalls.length).toBe(before);
	});

	it("has no chainless form, also where one chain is served (MC-53), and refuses an unserved chain", async () => {
		expect((await rpc("eth_chainId", [], "/v1/bundler")).status).toBe(404);
		const { status, body } = await rpc("eth_chainId", [], "/v1/bundler/999");
		expect(status).toBe(400);
		expect(body).toMatchObject({ error: "unsupported-chain" });
	});

	it.each(["/v1/bundler", "/v1/rpc", "/v1/userops"])(
		"answers 404 on the removed POST %s, with a session and an Origin",
		async (url) => {
			const res = await ctx.app.inject({
				method: "POST",
				url,
				headers: {
					authorization: `Bearer ${sessionToken}`,
					origin: TENANT_A.walletOrigin,
				},
				payload:
					url === "/v1/userops"
						? { userOperation: makeOp(90), chainId: 31337 }
						: { jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] },
			});
			expect(res.statusCode).toBe(404);
		},
	);

	it.each([
		["/v1/tx-mappings", { origin: TENANT_A.walletOrigin }],
		["/v1/admin/tx-mappings", { authorization: `Bearer ${ADMIN_KEY}` }],
	] as const)(
		"answers 400 chain-required on %s without chainId, though one chain is served",
		async (url, headers) => {
			const res = await ctx.app.inject({ method: "GET", url, headers });
			expect(res.statusCode).toBe(400);
			expect(res.json()).toMatchObject({
				error: "chain-required",
				servedChainIds: [31337],
			});
			const named = await ctx.app.inject({
				method: "GET",
				url: `${url}?chainId=31337`,
				headers,
			});
			expect(named.statusCode).toBe(200);
		},
	);

	it("forwards eth_estimateUserOperationGas for the session wallet, against the SERVER EntryPoint", async () => {
		const { status, body } = await rpc("eth_estimateUserOperationGas", [
			{ sender: walletAddress, nonce: "0x1", callData: "0x" },
			ENTRY_POINT,
		]);
		expect(status).toBe(200);
		expect(body.result).toMatchObject({ callGasLimit: "0x30000" });
		const estimate = ctx.bundlerCalls
			.filter((c) => c.method === "eth_estimateUserOperationGas")
			.at(-1);
		assert(estimate, "expected an eth_estimateUserOperationGas call");
		expect(estimate.params[1]).toBe(ENTRY_POINT);
		expect((estimate.params[0] as { sender: string }).sender).toBe(
			walletAddress,
		);
	});

	it("refuses to estimate for a wallet the session does not own", async () => {
		const before = ctx.bundlerCalls.length;
		const { body } = await rpc("eth_estimateUserOperationGas", [
			{
				sender: "0x9999999999999999999999999999999999999999",
				nonce: "0x1",
				callData: "0x",
			},
			ENTRY_POINT,
		]);
		expect(body.error).toMatchObject({
			code: -32020,
			data: { reason: "sender-binding" },
		});
		expect(ctx.bundlerCalls.length).toBe(before);
	});

	it("refuses a foreign EntryPoint and a state override", async () => {
		const foreign = await rpc("eth_estimateUserOperationGas", [
			{ sender: walletAddress, nonce: "0x1", callData: "0x" },
			"0x9999999999999999999999999999999999999999",
		]);
		expect(foreign.body.error?.code).toBe(-32010);
		const withOverride = await rpc("eth_estimateUserOperationGas", [
			{ sender: walletAddress, nonce: "0x1", callData: "0x" },
			ENTRY_POINT,
			{ [target]: { balance: "0x1" } },
		]);
		expect(withOverride.body.error?.code).toBe(-32602);
	});

	it("eth_sendUserOperation goes through the relay pipeline: server hash, audit row, bundler submission", async () => {
		const { status, body } = await rpc("eth_sendUserOperation", [
			makeOp(1),
			ENTRY_POINT,
		]);
		expect(status).toBe(200);
		expect(body.result).toMatch(/^0x[0-9a-f]{64}$/);

		const send = ctx.bundlerCalls
			.filter((c) => c.method === "eth_sendUserOperation")
			.at(-1);
		assert(send, "expected an eth_sendUserOperation call");
		expect(send.params[1]).toBe(ENTRY_POINT);

		// the audit trail, under the server-computed hash
		const row = await ctx.app.inject({
			method: "GET",
			url: `/v1/userops/${body.result}`,
			headers: { authorization: `Bearer ${sessionToken}` },
		});
		expect(row.statusCode).toBe(200);
		expect((row.json() as { status: string }).status).toBe("submitted");
	});

	it("is idempotent: a resubmission answers the same hash and sends nothing to the bundler again", async () => {
		const op = makeOp(2);
		const sent = ctx.bundlerCalls.filter(
			(c) => c.method === "eth_sendUserOperation",
		).length;
		const first = await rpc("eth_sendUserOperation", [op, ENTRY_POINT]);
		const again = await rpc("eth_sendUserOperation", [op, ENTRY_POINT]);
		expect(again.body.result).toBe(first.body.result);

		expect(
			ctx.bundlerCalls.filter((c) => c.method === "eth_sendUserOperation")
				.length,
		).toBe(sent + 1);

		const metrics = (await ctx.app.inject({ method: "GET", url: "/metrics" }))
			.body;
		expect(metrics).toMatch(
			/giano_bundler_relay_requests_total\{(?=[^}]*method="eth_sendUserOperation")(?=[^}]*outcome="duplicate")[^}]*\} [1-9]/,
		);
	});

	it("answers -32021 once the tenant's submissions per minute are spent, and sends nothing more", async () => {
		// Its own app over the same database, so the window starts empty and is two wide.
		const mock = createMockBundlerFetch();
		const limited = await buildApp({
			config: { ...ctx.config, USEROP_RATE_LIMIT_PER_MINUTE: 2 },
			db: ctx.db,
			fetchImpl: mock.fetchImpl,
		});
		try {
			const answers = [];
			for (const nonce of [30, 31, 32])
				answers.push(
					await sendUserOperation(limited, sessionToken, makeOp(nonce)),
				);
			expect(answers.map((answer) => answer.status)).toEqual([200, 200, 200]);
			expect(answers[0].hash).toMatch(/^0x[0-9a-f]{64}$/);
			expect(answers[1].hash).toMatch(/^0x[0-9a-f]{64}$/);
			expect(answers[2].hash).toBeUndefined();
			expect(answers[2].error).toEqual({
				code: RELAY.rateLimited,
				message: "tenant relay limit of 2/minute exceeded",
			});
			expect(
				mock.calls.filter((c) => c.method === "eth_sendUserOperation"),
			).toHaveLength(2);
			// A resubmission of an accepted operation is refused too: the limit counts requests.
			expect(
				(await sendUserOperation(limited, sessionToken, makeOp(30))).error
					?.code,
			).toBe(RELAY.rateLimited);
		} finally {
			await limited.close();
		}
	});

	it("applies the relay policy, with the rule results in error.data", async () => {
		const { body } = await rpc("eth_sendUserOperation", [
			makeOp(3, { sender: "0x9999999999999999999999999999999999999999" }),
			ENTRY_POINT,
		]);
		expect(body.error?.code).toBe(-32020);
		expect(body.error?.message).toContain("sender-binding");
		const policy = body.error?.data?.policy as {
			rule: string;
			passed: boolean;
		}[];
		const senderBinding = policy.find((r) => r.rule === "sender-binding");
		assert(senderBinding, "expected a sender-binding rule result");
		expect(senderBinding.passed).toBe(false);

		const overCap = await rpc("eth_sendUserOperation", [
			makeOp(4, { callGasLimit: "0x4c4b4000" }),
			ENTRY_POINT,
		]);
		expect(overCap.body.error?.message).toContain("call-gas-cap");
	});

	it("never submits against an EntryPoint named by the request", async () => {
		const before = ctx.bundlerCalls.filter(
			(c) => c.method === "eth_sendUserOperation",
		).length;
		const { body } = await rpc("eth_sendUserOperation", [
			makeOp(5),
			"0x9999999999999999999999999999999999999999",
		]);
		expect(body.error?.code).toBe(-32010);
		expect(
			ctx.bundlerCalls.filter((c) => c.method === "eth_sendUserOperation")
				.length,
		).toBe(before);
	});

	it("forwards receipt and by-hash lookups, and validates their parameters", async () => {
		const hash = `0x${"cd".repeat(32)}`;
		expect((await rpc("eth_getUserOperationReceipt", [hash])).body).toEqual({
			jsonrpc: "2.0",
			id: 7,
			result: null,
		});
		expect(ctx.bundlerCalls.at(-1)).toMatchObject({
			method: "eth_getUserOperationReceipt",
			params: [hash],
		});
		expect(
			(await rpc("eth_getUserOperationByHash", [hash])).body.result,
		).toBeNull();
		expect(
			(await rpc("eth_getUserOperationReceipt", ["not-a-hash"])).body.error
				?.code,
		).toBe(-32602);
	});

	describe("user-operation hex (B6)", () => {
		it("refuses call data that is not whole bytes, naming the field, before the policy and the bundler", async () => {
			const before = ctx.bundlerCalls.length;
			const { status, body } = await rpc("eth_sendUserOperation", [
				makeOp(40, { callData: "0xabc" }),
				ENTRY_POINT,
			]);
			expect(status).toBe(200);
			expect(body.error?.code).toBe(-32602);
			expect(body.error?.message).toContain("callData");
			expect(ctx.bundlerCalls.length).toBe(before);
		});

		it("refuses a quantity of more than 64 hex digits, naming the field", async () => {
			const before = ctx.bundlerCalls.length;
			const { body } = await rpc("eth_sendUserOperation", [
				makeOp(41, { maxFeePerGas: `0x${"1".repeat(65)}` }),
				ENTRY_POINT,
			]);
			expect(body.error?.code).toBe(-32602);
			expect(body.error?.message).toContain("maxFeePerGas");
			expect(ctx.bundlerCalls.length).toBe(before);
		});

		it("accepts a quantity of exactly 64 hex digits as well formed", async () => {
			const { body } = await rpc("eth_estimateUserOperationGas", [
				{
					sender: walletAddress,
					nonce: `0x${"f".repeat(64)}`,
					callData: "0x",
				},
				ENTRY_POINT,
			]);
			expect(body.error?.code).not.toBe(-32602);
		});

		it("refuses odd-length data and an oversized quantity on estimation too", async () => {
			const before = ctx.bundlerCalls.length;
			const odd = await rpc("eth_estimateUserOperationGas", [
				{ sender: walletAddress, nonce: "0x1", callData: "0x1" },
				ENTRY_POINT,
			]);
			expect(odd.body.error?.code).toBe(-32602);
			expect(odd.body.error?.message).toContain("callData");
			const big = await rpc("eth_estimateUserOperationGas", [
				{
					sender: walletAddress,
					nonce: `0x${"1".repeat(65)}`,
					callData: "0x",
				},
				ENTRY_POINT,
			]);
			expect(big.body.error?.code).toBe(-32602);
			expect(big.body.error?.message).toContain("nonce");
			expect(ctx.bundlerCalls.length).toBe(before);
		});
	});

	it("relays nothing it was not built for", async () => {
		const { body } = await rpc("eth_sendRawTransaction", ["0x00"]);
		expect(body.error?.code).toBe(-32601);
		expect(
			(await rpc("pimlico_getUserOperationGasPrice")).body.error?.code,
		).toBe(-32601);
	});

	it('counts a method it does not serve as method="other", never under the caller\'s text', async () => {
		const probe = `probe_${"x".repeat(50)}`;
		expect((await rpc(probe)).body.error?.code).toBe(-32601);
		expect((await rpc("eth_chainId")).body.result).toBe("0x7a69");

		const metrics = (await ctx.app.inject({ method: "GET", url: "/metrics" }))
			.body;
		expect(metrics).not.toContain("probe_");
		expect(metrics).toMatch(
			/giano_bundler_relay_requests_total\{(?=[^}]*method="other")(?=[^}]*outcome="method-not-found")[^}]*\} [1-9]/,
		);
		expect(metrics).toMatch(
			/giano_bundler_relay_requests_total\{(?=[^}]*method="eth_chainId")(?=[^}]*outcome="ok")[^}]*\} [1-9]/,
		);
	});

	it("refuses a method name over 64 characters with 400, without echoing it", async () => {
		const method = `longprobe_${"x".repeat(55)}`;
		const res = await rpc(method);
		expect(res.status).toBe(400);
		expect(JSON.stringify(res.body)).not.toContain("longprobe_");
	});
});
