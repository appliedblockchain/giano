import * as http from "node:http";
import {
	createPublicClient,
	HttpRequestError,
	http as httpTransport,
	TimeoutError,
} from "viem";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { paymasterState } from "../src/db/schema.js";
import { BundlerRpcError } from "../src/services/bundler.js";
import { probeChain, recordVerification } from "../src/services/chain-probe.js";
import {
	type ChainVerification,
	probeFailureCategory,
	verifyChain,
} from "../src/services/chain-verify.js";
import {
	ADMIN,
	PLATFORM_ENV,
	platformSignIn,
	type SponsorshipTestContext,
	startMockRpc,
	startSponsorshipStack,
	startTestStack,
	stopTestStack,
	TEST_PAYMASTER_ADDRESS,
	type TestContext,
} from "./setup.js";

/**
 * GET /v1/platform/chains (specs/PLATFORM-ADMIN-SPECS.md §10, openspec platform-chain-status): what
 * only wallet-api can see about each chain, probed in parallel with a 3-second timeout each.
 */

const ENTRY_POINT = "0x433709009B8330FDa32311DF1C2AFA402eD8D009";
const FACTORY = "0x2222222222222222222222222222222222222222";

/** A node that answers every request 429, as a rate-limiting provider does. */
function startRateLimitedNode(): Promise<{
	url: string;
	close: () => Promise<void>;
}> {
	const server = http.createServer((_req, res) => {
		res.writeHead(429, { "content-type": "text/plain" });
		res.end("slow down");
	});
	return new Promise((resolve) => {
		server.listen(0, "127.0.0.1", () => {
			const { port } = server.address() as { port: number };
			resolve({
				// A key in the path, as Alchemy's /v2/<key> and Infura's /v3/<key> carry one.
				url: `http://127.0.0.1:${port}/v2/sk-provider-key`,
				close: () => new Promise((done) => server.close(() => done())),
			});
		});
	});
}

/** A node that accepts the connection and never answers. */
function startSilentNode(): Promise<{
	url: string;
	close: () => Promise<void>;
}> {
	const held: http.ServerResponse[] = [];
	const server = http.createServer((_req, res) => {
		held.push(res);
	});
	return new Promise((resolve) => {
		server.listen(0, "127.0.0.1", () => {
			const { port } = server.address() as { port: number };
			resolve({
				url: `http://127.0.0.1:${port}`,
				close: () =>
					new Promise((done) => {
						for (const res of held) res.destroy();
						server.closeAllConnections();
						server.close(() => done());
					}),
			});
		});
	});
}

const get = (ctx: TestContext, token?: string) =>
	ctx.app.inject({
		method: "GET",
		url: "/v1/platform/chains",
		headers: token ? { authorization: `Bearer ${token}` } : {},
	});

describe("two chains, one of them down", () => {
	let ctx: TestContext;
	let node: Awaited<ReturnType<typeof startMockRpc>>;
	let silent: Awaited<ReturnType<typeof startSilentNode>>;

	beforeAll(async () => {
		node = await startMockRpc(undefined, { head: 100n });
		silent = await startSilentNode();
		ctx = await startTestStack({
			...PLATFORM_ENV,
			GIANO_CHAINS: JSON.stringify(
				[
					{ chainId: 31337, name: "Devnet A", rpcUrl: node.url },
					{ chainId: 31338, name: "Devnet B", rpcUrl: silent.url },
				].map((chain) => ({
					...chain,
					entryPoint: ENTRY_POINT,
					walletApi: {
						bundlerUrl: `http://bundler-${chain.chainId}.internal:4337`,
						factory: FACTORY,
					},
				})),
			),
		});
	});

	afterAll(async () => {
		await stopTestStack(ctx);
		await node.close();
		await silent.close();
	});

	it("refuses a request without a platform admin session", async () => {
		expect((await get(ctx)).statusCode).toBe(401);
	});

	it("answers within about three seconds: the live chain complete, the dead one's node unreachable", async () => {
		const token = await platformSignIn(ctx.app, ADMIN);
		const started = Date.now();
		const response = await get(ctx, token);
		const elapsed = Date.now() - started;

		expect(response.statusCode).toBe(200);
		expect(elapsed).toBeLessThan(4_500);
		const { signer, chains } = response.json();
		expect(signer).toBe("disabled");
		expect(chains.map((chain: { chainId: number }) => chain.chainId)).toEqual([
			31337, 31338,
		]);
		expect(chains[0]).toMatchObject({
			name: "Devnet A",
			registryStatus: "ready",
			node: { reachable: true, headBlock: "100" },
			bundler: {
				reachable: true,
				entryPointSupported: true,
				gasPriceWei: "1000000000",
				executorsUnknown: null,
				laneStuckAfterSeconds: 270,
				executors: [
					{
						address: "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
						balanceWei: "1000000000000000000",
						busy: true,
						busySince: "2027-01-15T08:00:00.000Z",
						heldSeconds: 90,
						latestNonce: 41,
						pendingNonce: 42,
					},
					{
						address: "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65",
						balanceWei: "0",
						busy: false,
						busySince: null,
						heldSeconds: null,
						latestNonce: 0,
						pendingNonce: 0,
					},
				],
			},
			paymaster: null,
		});
		expect(chains[0].node.headAgeSeconds).toBeLessThan(10);
		expect(chains[1]).toMatchObject({
			name: "Devnet B",
			node: { reachable: false, headBlock: null, headAgeSeconds: null },
			// its bundler is a different endpoint, and answers
			bundler: { reachable: true },
		});
		// no node or bundler URL, internal or keyed, ever leaves the API
		expect(response.body).not.toMatch(/127\.0\.0\.1|internal|http:/);
	}, 10_000);

	it("reports executors as unknown, not a failure, where the bundler will not say", async () => {
		const token = await platformSignIn(ctx.app, ADMIN);
		const chain = ctx.app.chains.get(31337);
		const refused = vi
			.spyOn(chain.bundler, "executors")
			.mockRejectedValue(new BundlerRpcError(-32601, "Method not found"));
		try {
			const [live] = (await get(ctx, token)).json().chains;
			expect(live.bundler).toMatchObject({
				reachable: true,
				gasPriceWei: null,
				executors: null,
				executorsUnknown: "unsupported",
			});
		} finally {
			refused.mockRestore();
		}
		// its node failing is not the bundler lacking the method
		const failing = vi
			.spyOn(chain.bundler, "executors")
			.mockRejectedValue(new BundlerRpcError(-32603, "internal error"));
		try {
			const [live] = (await get(ctx, token)).json().chains;
			expect(live.bundler.executorsUnknown).toBe("unavailable");
		} finally {
			failing.mockRestore();
		}
		// a wrong shape (no address, a string for busy) is unknown for this chain, not a failed response
		for (const answer of [
			{ gasPriceWei: "nonsense", executors: [] },
			{
				gasPriceWei: "0x1",
				executors: [
					{
						balanceWei: "0x1",
						busy: "false",
						latestNonce: "0x0",
						pendingNonce: "0x0",
					},
				],
			},
		]) {
			const garbled = vi
				.spyOn(chain.bundler, "executors")
				.mockResolvedValue(answer);
			try {
				const response = await get(ctx, token);
				expect(response.statusCode).toBe(200);
				expect(response.json().chains[0].bundler).toMatchObject({
					executors: null,
					executorsUnknown: "unavailable",
				});
			} finally {
				garbled.mockRestore();
			}
		}
	}, 20_000);

	it("still shows the gas price and the lanes with addresses when the bundler also reports lane availability and pending lanes", async () => {
		const token = await platformSignIn(ctx.app, ADMIN);
		const chain = ctx.app.chains.get(31337);
		// giano-bundler's answer with KMS executor keys (OpenSpec hsm-signing-keys, design D5): each lane
		// with an address has `available`, and a key whose address is not known yet is listed apart.
		const answered = vi.spyOn(chain.bundler, "executors").mockResolvedValue({
			gasPriceWei: "0x77359400",
			laneStuckAfterSeconds: "0x10e",
			executors: [
				{
					address: "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
					available: true,
					balanceWei: "0xde0b6b3a7640000",
					busy: false,
					busySince: null,
					heldSeconds: null,
					latestNonce: "0x3",
					pendingNonce: "0x3",
				},
				{
					address: "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65",
					available: false,
					balanceWei: "0x0",
					busy: false,
					busySince: null,
					heldSeconds: null,
					latestNonce: "0x0",
					pendingNonce: "0x0",
				},
			],
			pendingLanes: [
				{
					keyRef:
						"arn:aws:kms:eu-west-2:123456789012:key/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
					available: false,
				},
			],
		});
		try {
			const response = await get(ctx, token);
			expect(response.statusCode).toBe(200);
			expect(response.json().chains[0].bundler).toMatchObject({
				gasPriceWei: "2000000000",
				executorsUnknown: null,
				laneStuckAfterSeconds: 270,
				executors: [
					{
						address: "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
						balanceWei: "1000000000000000000",
						busy: false,
						busySince: null,
						heldSeconds: null,
						latestNonce: 3,
						pendingNonce: 3,
					},
					{
						address: "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65",
						balanceWei: "0",
						busy: false,
						busySince: null,
						heldSeconds: null,
						latestNonce: 0,
						pendingNonce: 0,
					},
				],
			});
			// The pending lane has no address, so it is not an executor of the chain.
			expect(response.json().chains[0].bundler.executors).toHaveLength(2);
		} finally {
			answered.mockRestore();
		}
	});

	it("reports when the prober last looked, not the boot time", async () => {
		const token = await platformSignIn(ctx.app, ADMIN);
		const chain = ctx.app.chains.get(31337);
		const thirtySecondsAgo = new Date(Date.now() - 30_000);
		chain.lastProbe = { at: thirtySecondsAgo, ok: true };

		const [live] = (await get(ctx, token)).json().chains;
		expect(live.lastProbe).toEqual({
			at: thirtySecondsAgo.toISOString(),
			ok: true,
		});

		await probeChain(chain, { log: ctx.app.log, onStatus: () => {} });
		expect(chain.lastProbe?.ok).toBe(true);
		expect(chain.lastProbe?.at.getTime() ?? 0).toBeGreaterThan(
			thirtySecondsAgo.getTime(),
		);
	}, 10_000);

	it("records a recovering chain's full verification, and keeps it unavailable while it fails", async () => {
		const chain = ctx.app.chains.get(31338);
		chain.status = "unavailable";
		const failed: ChainVerification = {
			chainId: 31338,
			reachable: false,
			failures: [{ kind: "unreachable", detail: "http 503" }],
		};
		await probeChain(chain, {
			log: ctx.app.log,
			onStatus: () => {},
			verify: async () => failed,
		});
		expect(chain.status).toBe("unavailable");
		// the failure keeps its category
		expect(chain.verification?.failures).toEqual([
			{ kind: "unreachable", detail: "http 503" },
		]);
		expect(chain.lastProbe).toMatchObject({ ok: false, detail: "http 503" });

		await probeChain(chain, {
			log: ctx.app.log,
			onStatus: () => {},
			verify: async () => ({
				chainId: 31338,
				reachable: true,
				failures: [],
				probeAddress: "0x1111111111111111111111111111111111111111",
			}),
		});
		expect(chain.status).toBe("ready");
		expect(chain.verification?.failures).toEqual([]);
	});

	it("warns when it admits a chain whose paymaster implementation came from Upgraded logs", async () => {
		const chain = ctx.app.chains.get(31338);
		const warn = vi.spyOn(ctx.app.log, "warn");
		const admit = async (unverified: boolean) => {
			chain.status = "unavailable";
			warn.mockClear();
			await probeChain(chain, {
				log: ctx.app.log,
				onStatus: () => {},
				verify: async () => ({
					chainId: 31338,
					reachable: true,
					failures: [],
					probeAddress: "0x1111111111111111111111111111111111111111",
					...(unverified ? { paymasterImplementationUnverified: true } : {}),
				}),
			});
			expect(chain.status).toBe("ready");
			return warn.mock.calls.filter(([, message]) =>
				String(message).includes("read from Upgraded logs"),
			);
		};
		try {
			expect(await admit(false)).toEqual([]);
			expect(await admit(true)).toEqual([
				[
					{ chainId: 31338 },
					expect.stringMatching(
						/^chain 31338: the paymaster implementation was read from Upgraded logs, not verified against the implementation slot/,
					),
				],
			]);
		} finally {
			warn.mockRestore();
		}
	});
});

describe("what a failed read leaves on a chain", () => {
	let ctx: TestContext;
	let limited: Awaited<ReturnType<typeof startRateLimitedNode>>;

	beforeAll(async () => {
		limited = await startRateLimitedNode();
		ctx = await startTestStack(PLATFORM_ENV);
	});

	afterAll(async () => {
		await stopTestStack(ctx);
		await limited.close();
	});

	it("keeps a category, never the node's URL, when a ready chain's probe fails, and the response has none", async () => {
		const chain = ctx.app.chains.get(31337);
		chain.status = "ready";
		// The prober reads through the chain's own client: point it at a node that refuses.
		(chain as { publicClient: unknown }).publicClient = createPublicClient({
			transport: httpTransport(limited.url, { retryCount: 0 }),
		});
		await probeChain(chain, { log: ctx.app.log, onStatus: () => {} });
		expect(chain.status).toBe("unavailable");
		expect(chain.lastProbe).toMatchObject({ ok: false, detail: "http 429" });

		// and a full verification that failed the same way: a category, and the error kept apart
		const verification = await verifyChain(
			chain.descriptor,
			chain.publicClient,
		);
		expect(verification.failures).toEqual([
			{ kind: "unreachable", detail: "http 429" },
		]);
		expect(verification.unreachableError).toBeInstanceOf(HttpRequestError);
		recordVerification(chain, verification);
		expect(JSON.stringify(chain.verification)).not.toContain(limited.url);
		expect(chain.lastProbe).toMatchObject({ ok: false, detail: "http 429" });

		const token = await platformSignIn(ctx.app, ADMIN);
		const response = await get(ctx, token);
		expect(response.statusCode).toBe(200);
		expect(response.body).not.toMatch(/sk-provider-key|127\.0\.0\.1|URL:/);
		expect(response.json().chains[0].verification.failures).toEqual([
			{ kind: "unreachable" },
		]);
	}, 10_000);
});

describe("probeFailureCategory", () => {
	it("names the kind of failure from viem's errors and their causes, never the message", () => {
		const url = "https://base.example/v2/sk-provider-key";
		expect(probeFailureCategory(new TimeoutError({ body: {}, url }))).toBe(
			"timeout",
		);
		expect(
			probeFailureCategory(new HttpRequestError({ url, status: 429 })),
		).toBe("http 429");
		expect(
			probeFailureCategory(
				new HttpRequestError({
					url,
					cause: Object.assign(new Error("connect ECONNREFUSED"), {
						code: "ECONNREFUSED",
					}),
				}),
			),
		).toBe("connection refused");
		expect(probeFailureCategory(new Error(`fetch failed: ${url}`))).toBe(
			"unreachable",
		);
	});
});

describe("a sponsoring chain", () => {
	let ctx: SponsorshipTestContext;

	beforeAll(async () => {
		ctx = await startSponsorshipStack(PLATFORM_ENV);
		await ctx.db.insert(paymasterState).values({
			chainId: 31337,
			paymasterAddress: TEST_PAYMASTER_ADDRESS.toLowerCase(),
			depositWei: "5000",
			treasuryWei: "100",
			stakeWei: "1000",
			invariantSlackWei: "40",
			lastSyncedBlock: 90n,
			checkedAt: new Date("2026-11-03T12:00:00Z"),
		});
	});

	afterAll(async () => {
		await stopTestStack(ctx);
	});

	it("reports the signer once, and the paymaster's ledger with the watcher's lag behind the head", async () => {
		// this stack's node is at genesis; the watcher's lag needs a head ahead of what it synced
		const chain = ctx.app.chains.get(31337);
		const request = chain.publicClient.request.bind(chain.publicClient);
		vi.spyOn(chain.publicClient, "request").mockImplementation((async (
			args: { method: string },
			options?: object,
		) => {
			const result = await request(args as never, options as never);
			return args.method === "eth_getBlockByNumber"
				? { ...(result as object), number: "0x64" }
				: result;
		}) as never);
		const token = await platformSignIn(ctx.app, ADMIN);
		const response = await get(ctx, token);
		expect(response.statusCode).toBe(200);
		const { signer, chains } = response.json();
		expect(signer).toBe("ok");
		expect(chains[0].paymaster).toEqual({
			address: TEST_PAYMASTER_ADDRESS,
			depositWei: "5000",
			treasuryWei: "100",
			stakeWei: "1000",
			invariantSlackWei: "40",
			lastSyncedBlock: "90",
			watcherLagBlocks: 10,
			checkedAt: "2026-11-03T12:00:00.000Z",
		});
	});
});
