import {
	isNotConnectedError,
	RPC_ERRORS,
} from "@appliedblockchain/giano-wallet-transport";
import type { Address, Hex } from "viem";
import { describe, expect, it, vi } from "vitest";
import { pendingOf } from "../helpers";
import {
	ACCOUNT,
	ADD_OWNER,
	DAPP,
	DAPP_CONTRACT,
	harness,
} from "../support/host-harness";

describe("wallet_sendCalls (EIP-5792 batches)", () => {
	const TOKEN: Address = "0x5555555555555555555555555555555555555555";
	const APPROVE: Hex = "0x095ea7b3";
	const FUND: Hex = "0xabcdef01";
	const batch = (overrides: Record<string, unknown> = {}) => [
		{
			version: "2.0.0",
			chainId: "0x7a69",
			from: ACCOUNT,
			atomicRequired: false,
			calls: [
				{ to: TOKEN, data: APPROVE },
				{ to: DAPP_CONTRACT, value: "0x05", data: FUND },
			],
			...overrides,
		},
	];
	/** The calls of {@link batch}, as the consent screen and the provider get them. */
	const CALLS = [
		{ to: TOKEN, value: "0x0", data: APPROVE },
		{ to: DAPP_CONTRACT, value: "0x5", data: FUND },
	];

	it("asks one transaction consent carrying every call, and leaves params as sent", async () => {
		const { handler, requests, context } = harness();
		const params = batch();
		const call = handler("wallet_sendCalls", params, context);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		expect(requests.current).toMatchObject({
			kind: "transaction",
			method: "wallet_sendCalls",
			chainName: "Chain 31337",
		});
		expect(pendingOf(requests, "transaction").params).toBe(params);
		expect(pendingOf(requests, "transaction").calls).toEqual(CALLS);
		pendingOf(requests).approve();
		await expect(call).resolves.toBe("result:wallet_sendCalls");
	});

	it("forwards an approved batch with the calls it showed, bound to the checked account", async () => {
		const { handler, requests, calls, context } = harness();
		const call = handler(
			"wallet_sendCalls",
			batch({
				from: undefined,
				// Optional capabilities are ignored: they never reach the provider.
				capabilities: {
					paymasterService: { url: "https://pm.example", optional: true },
				},
			}),
			context,
		);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		const shown = pendingOf(requests, "transaction").calls;
		pendingOf(requests).approve();
		await call;
		const forwarded = calls.filter(
			(entry) => entry.method === "wallet_sendCalls",
		);
		expect(forwarded).toHaveLength(1);
		expect(forwarded[0].params).toEqual([
			{
				version: "2.0.0",
				chainId: "0x7a69",
				from: ACCOUNT,
				atomicRequired: true,
				calls: CALLS,
			},
		]);
		// The very calls the screen showed, not a second reading of the request.
		expect((forwarded[0].params as [{ calls: unknown }])[0].calls).toBe(shown);
	});

	it("answers 4001 on rejection without touching the provider", async () => {
		const { handler, requests, calls, context } = harness();
		const call = handler("wallet_sendCalls", batch(), context);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		pendingOf(requests).reject();
		await expect(call).rejects.toMatchObject({
			code: RPC_ERRORS.USER_REJECTED,
		});
		expect(calls.map((entry) => entry.method)).not.toContain(
			"wallet_sendCalls",
		);
	});

	it("refuses an origin with no grant with the marked 4100, with no consent and no restore", async () => {
		const { handler, requests, calls, context } = harness(31337, {
			connected: false,
			account: false,
		});
		const refusal = await handler("wallet_sendCalls", batch(), context).catch(
			(error: unknown) => error,
		);
		expect(refusal).toMatchObject({ code: RPC_ERRORS.UNAUTHORIZED });
		expect(isNotConnectedError(refusal)).toBe(true);
		expect(requests.current).toBeNull();
		expect(calls).toEqual([]);
	});

	it("restores a lost account before consent, with no prompt of its own", async () => {
		const { handler, requests, calls, context } = harness(31337, {
			account: false,
		});
		const call = handler("wallet_sendCalls", batch(), context);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		expect(calls.map((entry) => entry.method)).toEqual([
			"giano_restoreAccount",
		]);
		pendingOf(requests).approve();
		await expect(call).resolves.toBe("result:wallet_sendCalls");
	});

	it("answers a disconnect when the account cannot be restored", async () => {
		const { handler, requests, context } = harness(31337, {
			account: false,
			restore: false,
		});
		await expect(
			handler("wallet_sendCalls", batch(), context),
		).rejects.toMatchObject({ code: RPC_ERRORS.DISCONNECTED });
		expect(requests.current).toBeNull();
	});

	it.each([
		["another chain", { chainId: "0x1" }, 5710],
		["a version other than 2.0.0", { version: "1.0" }, -32602],
		[
			"a sender other than the connected account",
			{ from: "0x4444444444444444444444444444444444444444" },
			4100,
		],
		["no call", { calls: [] }, -32602],
		[
			"more calls than the limit",
			{ calls: Array(11).fill({ to: TOKEN, data: APPROVE }) },
			5740,
		],
		[
			"a call with no to (a contract creation)",
			{ calls: [{ to: TOKEN, data: APPROVE }, { data: "0x6080" }] },
			-32602,
		],
		["an id of the application's", { id: "batch-1" }, -32602],
		[
			"a required paymasterService capability",
			{ capabilities: { paymasterService: { url: "https://pm.example" } } },
			5700,
		],
		[
			"a required capability on one call",
			{
				calls: [
					{ to: TOKEN, data: APPROVE },
					{
						to: DAPP_CONTRACT,
						data: FUND,
						capabilities: { paymasterService: { url: "https://pm.example" } },
					},
				],
			},
			5700,
		],
		["calls that are not a list", { calls: "0x" }, -32602],
	])("refuses %s before any consent screen", async (_name, overrides, code) => {
		const { handler, requests, calls, context } = harness();
		await expect(
			handler("wallet_sendCalls", batch(overrides), context),
		).rejects.toMatchObject({ code });
		expect(requests.current).toBeNull();
		expect(calls.map((entry) => entry.method)).not.toContain(
			"wallet_sendCalls",
		);
	});

	it("lets a batch with an optional capability go on to consent", async () => {
		const { handler, requests, context } = harness();
		const call = handler(
			"wallet_sendCalls",
			batch({
				capabilities: {
					paymasterService: { url: "https://pm.example", optional: true },
				},
			}),
			context,
		);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		expect(pendingOf(requests, "transaction").calls).toEqual(CALLS);
		pendingOf(requests).reject();
		await expect(call).rejects.toMatchObject({
			code: RPC_ERRORS.USER_REJECTED,
		});
	});

	it("refuses a self-call hidden in a batch, before consent or the provider", async () => {
		const { handler, requests, calls, context } = harness();
		await expect(
			handler(
				"wallet_sendCalls",
				batch({
					calls: [
						{ to: TOKEN, data: APPROVE },
						{ to: ACCOUNT, data: ADD_OWNER },
					],
				}),
				context,
			),
		).rejects.toMatchObject({
			code: RPC_ERRORS.UNAUTHORIZED,
			message: expect.stringContaining("giano_openWalletManagement"),
		});
		expect(requests.current).toBeNull();
		expect(calls.map((entry) => entry.method)).not.toContain(
			"wallet_sendCalls",
		);
	});

	it("refuses a self-call after consent, when the account became a target of the batch", async () => {
		const OTHER: Address = "0x4444444444444444444444444444444444444444";
		const { handler, requests, calls, context, setAccount } = harness();
		// No `from`, so only the self-call check can catch the change of account.
		const call = handler(
			"wallet_sendCalls",
			batch({
				from: undefined,
				calls: [
					{ to: TOKEN, data: APPROVE },
					{ to: OTHER, data: ADD_OWNER },
				],
			}),
			context,
		);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		// While the user decides, the provider comes to hold the account the batch calls.
		setAccount(OTHER);
		pendingOf(requests).approve();
		await expect(call).rejects.toMatchObject({
			code: RPC_ERRORS.UNAUTHORIZED,
			message: expect.stringContaining("giano_openWalletManagement"),
		});
		expect(calls.map((entry) => entry.method)).not.toContain(
			"wallet_sendCalls",
		);
	});

	it("refuses after consent a batch whose sender is no longer the account", async () => {
		const OTHER: Address = "0x4444444444444444444444444444444444444444";
		const { handler, requests, calls, context, setAccount } = harness();
		const call = handler("wallet_sendCalls", batch(), context);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		setAccount(OTHER);
		pendingOf(requests).approve();
		await expect(call).rejects.toMatchObject({ code: 4100 });
		expect(calls.map((entry) => entry.method)).not.toContain(
			"wallet_sendCalls",
		);
	});

	it("refuses after consent a batch with no sender when the account changed", async () => {
		const OTHER: Address = "0x4444444444444444444444444444444444444444";
		const { handler, requests, calls, context, setAccount } = harness();
		const call = handler(
			"wallet_sendCalls",
			batch({ from: undefined }),
			context,
		);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		// The calls were reviewed for ACCOUNT: they must not run from another account.
		setAccount(OTHER);
		pendingOf(requests).approve();
		await expect(call).rejects.toMatchObject({ code: 4100 });
		expect(calls.map((entry) => entry.method)).not.toContain(
			"wallet_sendCalls",
		);
	});

	it("refuses the batch when the origin is revoked during consent", async () => {
		const { handler, requests, calls, context, grants } = harness();
		const call = handler("wallet_sendCalls", batch(), context);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		grants.revoke(DAPP);
		pendingOf(requests).approve();
		const refusal = await call.catch((error: unknown) => error);
		expect(isNotConnectedError(refusal)).toBe(true);
		expect(calls.map((entry) => entry.method)).not.toContain(
			"wallet_sendCalls",
		);
	});

	it("allows a value-only transfer to the account inside a batch", async () => {
		const { handler, requests, context } = harness();
		const call = handler(
			"wallet_sendCalls",
			batch({
				calls: [
					{ to: TOKEN, data: APPROVE },
					{ to: ACCOUNT, value: "0x1" },
				],
			}),
			context,
		);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		expect(pendingOf(requests, "transaction").calls).toEqual([
			{ to: TOKEN, value: "0x0", data: APPROVE },
			{ to: ACCOUNT, value: "0x1", data: "0x" },
		]);
		pendingOf(requests).approve();
		await expect(call).resolves.toBe("result:wallet_sendCalls");
	});
});
