import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
	startTestStack,
	stopTestStack,
	TENANT_A,
	type TestContext,
} from "./setup.js";

let ctx: TestContext;

beforeAll(async () => {
	ctx = await startTestStack();
}, 120_000);

afterAll(async () => {
	if (ctx) await stopTestStack(ctx);
});

/**
 * The chain RPC read relay (POST /v1/rpc/:chainId): tenant-bound by Origin, read-only by
 * allowlist, so a wallet origin needs no node URL and a keyed provider URL stays server-side.
 */
describe("rpc relay (JSON-RPC reads)", () => {
	type RpcResult = {
		jsonrpc: "2.0";
		id: number;
		result?: unknown;
		error?: { code: number; message: string };
	};
	// `null` = send no Origin at all (an explicit `undefined` would just select the default).
	const rpc = async (
		method: string,
		params: unknown[] = [],
		url = "/v1/rpc/31337",
		origin: string | null = TENANT_A.walletOrigin,
	) => {
		const res = await ctx.app.inject({
			method: "POST",
			url,
			headers: origin ? { origin } : {},
			payload: { jsonrpc: "2.0", id: 3, method, params },
		});
		return { status: res.statusCode, body: res.json() as RpcResult };
	};

	it("requires a registered tenant Origin — no session needed, reads happen before sign-in", async () => {
		expect((await rpc("eth_chainId", [], "/v1/rpc/31337", null)).status).toBe(
			403,
		);
		expect(
			(await rpc("eth_chainId", [], "/v1/rpc/31337", "http://evil.example"))
				.status,
		).toBe(403);
		expect((await rpc("eth_chainId")).body).toEqual({
			jsonrpc: "2.0",
			id: 3,
			result: "0x7a69",
		});
	});

	it("forwards read methods to the chain node verbatim", async () => {
		const call = await rpc("eth_call", [
			{ to: "0x2222222222222222222222222222222222222222", data: "0x1234" },
			"latest",
		]);
		expect(call.status).toBe(200);
		expect(call.body.result).toMatch(/^0x[0-9a-f]{64}$/); // the mock node's abi-encoded address answer
		expect(
			(
				await rpc("eth_getCode", [
					"0x2222222222222222222222222222222222222222",
					"latest",
				])
			).body.result,
		).toBe("0x");
	});

	it("refuses anything outside the read allowlist", async () => {
		for (const method of [
			"eth_sendRawTransaction",
			"eth_sendTransaction",
			"debug_traceCall",
			"anvil_setBalance",
			"eth_sendUserOperation",
		]) {
			expect((await rpc(method, [])).body.error?.code).toBe(-32601);
		}
	});

	it('counts a refused method as method="other", so caller text never becomes a metric series', async () => {
		// Each distinct label value is a series prom-client keeps for the life of the process, and a
		// refusal takes no rate-limit slot: a caller-chosen label would let anyone grow the heap.
		const probes = Array.from(
			{ length: 5 },
			(_, i) => `probe${i}_${"x".repeat(50)}`,
		);
		for (const method of probes) {
			expect((await rpc(method)).body.error?.code).toBe(-32601);
		}
		expect(
			(await rpc("eth_getCode", [`0x${"22".repeat(20)}`, "latest"])).body.error,
		).toBeUndefined();

		const metrics = (await ctx.app.inject({ method: "GET", url: "/metrics" }))
			.body;
		expect(metrics).not.toMatch(/probe\d_/);
		expect(metrics).toMatch(
			/giano_rpc_relay_requests_total\{(?=[^}]*method="other")(?=[^}]*outcome="method-not-found")[^}]*\} [1-9]/,
		);
		expect(metrics).toMatch(
			/giano_rpc_relay_requests_total\{(?=[^}]*method="eth_getCode")(?=[^}]*outcome="ok")[^}]*\} [1-9]/,
		);
	});

	it("refuses a method name over 64 characters with 400, without echoing it", async () => {
		const { status, body } = await rpc(`longprobe_${"x".repeat(55)}`);
		expect(status).toBe(400);
		expect(JSON.stringify(body)).not.toContain("longprobe_");
	});

	it("refuses a body over 256 KiB with 413, before it is parsed", async () => {
		const res = await ctx.app.inject({
			method: "POST",
			url: "/v1/rpc/31337",
			headers: { origin: TENANT_A.walletOrigin },
			payload: {
				jsonrpc: "2.0",
				id: 3,
				method: "eth_call",
				params: [{ data: `0x${"00".repeat(128 * 1024)}` }, "latest"],
			},
		});
		expect(res.statusCode).toBe(413);
	});

	it("bounds eth_getLogs to RPC_RELAY_MAX_LOG_BLOCKS", async () => {
		const logs = (filter: Record<string, unknown>) =>
			rpc("eth_getLogs", [
				{ address: "0x2222222222222222222222222222222222222222", ...filter },
			]);
		for (const filter of [
			{ fromBlock: "0x0", toBlock: `0x${(9_999).toString(16)}` }, // exactly the limit
			{ blockHash: `0x${"ab".repeat(32)}` },
		]) {
			const { body } = await logs(filter);
			expect(body.error, JSON.stringify(filter)).toBeUndefined();
		}
		for (const filter of [
			{ fromBlock: "earliest", toBlock: "latest" },
			{ fromBlock: "0x0" },
			{ fromBlock: "0x0", toBlock: `0x${(10_000).toString(16)}` },
		]) {
			const { body } = await logs(filter);
			expect(body.error, JSON.stringify(filter)).toMatchObject({
				code: -32602,
			});
			expect(body.error?.message).toContain("10000 blocks");
		}
	});

	it("resolves the sole chain when the path names none, and refuses an unserved one", async () => {
		expect((await rpc("eth_chainId", [], "/v1/rpc")).body.result).toBe(
			"0x7a69",
		);
		const { status, body } = await rpc("eth_chainId", [], "/v1/rpc/999");
		expect(status).toBe(400);
		expect(body).toMatchObject({ error: "unsupported-chain" });
	});
});
