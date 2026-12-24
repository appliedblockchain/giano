import { gianoSmartWalletAbi } from "@appliedblockchain/giano-contracts";
import { MAX_BATCH_CALLS } from "@appliedblockchain/giano-wallet-core";
import { RPC_ERRORS } from "@appliedblockchain/giano-wallet-transport";
import { type Address, encodeFunctionData, type Hex } from "viem";
import { describe, expect, it, vi } from "vitest";
import { pendingOf } from "../helpers";
import {
	ACCOUNT,
	ADD_OWNER,
	DAPP_CONTRACT,
	execute,
	executeBatch,
	harness,
} from "../support/host-harness";

describe("self-calls from the application", () => {
	it.each([
		[
			"eth_sendTransaction to the account",
			"eth_sendTransaction",
			[{ to: ACCOUNT, data: ADD_OWNER }],
		],
		[
			"eth_sendTransaction to the account in another letter case",
			"eth_sendTransaction",
			[{ to: `0x${ACCOUNT.slice(2).toUpperCase()}`, data: ADD_OWNER }],
		],
		[
			"giano_prepareUserOperation with a self-call",
			"giano_prepareUserOperation",
			[[{ to: ACCOUNT, data: ADD_OWNER }]],
		],
		[
			"giano_prepareUserOperation with a self-call viem would encode",
			"giano_prepareUserOperation",
			[
				[
					{
						to: ACCOUNT,
						abi: gianoSmartWalletAbi,
						functionName: "addOwnerAddress",
						args: [DAPP_CONTRACT],
					},
				],
			],
		],
		[
			"giano_prepareUserOperation with a self-call in options.calls",
			"giano_prepareUserOperation",
			[[], { calls: [{ to: ACCOUNT, data: ADD_OWNER }] }],
		],
		[
			"giano_prepareUserOperation with self-call callData in options",
			"giano_prepareUserOperation",
			[[], { callData: execute(ACCOUNT, ADD_OWNER) }],
		],
		[
			"giano_signUserOperation with execute to the account",
			"giano_signUserOperation",
			[{ sender: ACCOUNT, callData: execute(ACCOUNT, ADD_OWNER) }],
		],
		[
			"giano_signUserOperation with a self-call inside executeBatch",
			"giano_signUserOperation",
			[
				{
					sender: ACCOUNT,
					callData: executeBatch([
						{ target: DAPP_CONTRACT, data: "0x" },
						{ target: ACCOUNT, data: ADD_OWNER },
					]),
				},
			],
		],
		[
			"giano_sendSignedUserOperation with execute to the account",
			"giano_sendSignedUserOperation",
			[{ sender: ACCOUNT, callData: execute(ACCOUNT, ADD_OWNER) }],
		],
	])(
		"refuses %s with 4100, before consent or the provider",
		async (_name, method, params) => {
			const { handler, requests, calls, context } = harness();
			await expect(handler(method, params, context)).rejects.toMatchObject({
				code: RPC_ERRORS.UNAUTHORIZED,
				message: expect.stringContaining("giano_openWalletManagement"),
			});
			expect(requests.current).toBeNull();
			expect(calls.map((entry) => entry.method)).not.toContain(method);
		},
	);

	it("refuses a self-call after restoring a lost account", async () => {
		const { handler, requests, calls, context } = harness(31337, {
			account: false,
		});
		await expect(
			handler(
				"eth_sendTransaction",
				[{ to: ACCOUNT, data: ADD_OWNER }],
				context,
			),
		).rejects.toMatchObject({ code: RPC_ERRORS.UNAUTHORIZED });
		expect(calls.map((entry) => entry.method)).toEqual([
			"giano_restoreAccount",
		]);
		expect(requests.current).toBeNull();
	});

	it.each([
		["giano_signUserOperation", [{ sender: ACCOUNT, callData: ADD_OWNER }]],
		["giano_signUserOperation", [{ sender: ACCOUNT }]],
		[
			"giano_signUserOperation",
			[
				{
					sender: ACCOUNT,
					callData: encodeFunctionData({
						abi: gianoSmartWalletAbi,
						functionName: "executeWithoutChainIdValidation",
						args: [[ADD_OWNER]],
					}),
				},
			],
		],
		["giano_prepareUserOperation", [[], { callData: ADD_OWNER }]],
	])(
		"refuses %s whose callData is not execute or executeBatch",
		async (method, params) => {
			const { handler, requests, calls, context } = harness();
			await expect(handler(method, params, context)).rejects.toMatchObject({
				code: RPC_ERRORS.UNAUTHORIZED,
			});
			expect(requests.current).toBeNull();
			expect(calls.map((entry) => entry.method)).not.toContain(method);
		},
	);

	it.each([
		[
			"params as a Set",
			"eth_sendTransaction",
			new Set([{ to: ACCOUNT, data: ADD_OWNER }]),
		],
		[
			"params as an object",
			"eth_sendTransaction",
			{ 0: { to: ACCOUNT, data: ADD_OWNER } },
		],
		["no params", "eth_sendTransaction", undefined],
		[
			"`to` as a String object",
			"eth_sendTransaction",
			[{ to: new String(ACCOUNT), data: ADD_OWNER }],
		],
		[
			"`data` as a String object",
			"eth_sendTransaction",
			[{ to: ACCOUNT, data: new String(ADD_OWNER) }],
		],
		["a transaction that is not an object", "eth_sendTransaction", [ACCOUNT]],
		["no transaction", "eth_sendTransaction", []],
		["a null transaction", "eth_sendTransaction", [null]],
		["a null call", "giano_prepareUserOperation", [[null]]],
		["a null user operation", "giano_signUserOperation", [null]],
		["no user operation", "giano_sendSignedUserOperation", []],
		[
			"calls as a Set",
			"giano_prepareUserOperation",
			[new Set([{ to: ACCOUNT, data: ADD_OWNER }])],
		],
		[
			"options.calls as a Set",
			"giano_prepareUserOperation",
			[[], { calls: new Set([{ to: ACCOUNT, data: ADD_OWNER }]) }],
		],
		[
			"a call `to` as a String object",
			"giano_prepareUserOperation",
			[[{ to: new String(ACCOUNT), data: ADD_OWNER }]],
		],
		[
			"callData as a String object",
			"giano_signUserOperation",
			[
				{
					sender: ACCOUNT,
					callData: new String(execute(ACCOUNT, ADD_OWNER)),
				},
			],
		],
	])(
		"refuses %s with 4100, because it cannot be checked",
		async (_name, method, params) => {
			const { handler, requests, calls, context } = harness();
			await expect(handler(method, params, context)).rejects.toMatchObject({
				code: RPC_ERRORS.UNAUTHORIZED,
				message: expect.stringContaining("cannot be checked"),
			});
			expect(requests.current).toBeNull();
			expect(calls.map((entry) => entry.method)).not.toContain(method);
		},
	);

	it.each([
		"eth_sendTransaction",
		"giano_prepareUserOperation",
		"giano_signUserOperation",
		"giano_sendSignedUserOperation",
	])(
		"refuses %s with 4900 when the account cannot be restored, before consent",
		async (method) => {
			const { handler, requests, calls, context } = harness(31337, {
				account: false,
				restore: false,
			});
			const params =
				method === "eth_sendTransaction"
					? [{ to: ACCOUNT, data: ADD_OWNER }]
					: method === "giano_prepareUserOperation"
						? [[{ to: ACCOUNT, data: ADD_OWNER }]]
						: [{ sender: ACCOUNT, callData: execute(ACCOUNT, ADD_OWNER) }];
			await expect(handler(method, params, context)).rejects.toMatchObject({
				code: RPC_ERRORS.DISCONNECTED,
			});
			expect(requests.current).toBeNull();
			expect(calls.map((entry) => entry.method)).toEqual([
				"giano_restoreAccount",
			]);
		},
	);

	it("checks again after consent, against the account the request will run with", async () => {
		const OTHER: Address = "0x4444444444444444444444444444444444444444";
		const { handler, requests, calls, context, setAccount } = harness();
		// No sender, so the host fills in the checked account and the request reaches consent.
		const call = handler(
			"giano_signUserOperation",
			[{ callData: execute(OTHER, ADD_OWNER) }],
			context,
		);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		// While the user decides, the dApp gets the provider onto another account.
		setAccount(OTHER);
		pendingOf(requests).approve();
		await expect(call).rejects.toMatchObject({
			code: RPC_ERRORS.UNAUTHORIZED,
		});
		expect(calls.map((entry) => entry.method)).not.toContain(
			"giano_signUserOperation",
		);
	});

	it("signs a user operation only as the account it checked", async () => {
		const { handler, requests, calls, context } = harness();
		const operation = { callData: execute(DAPP_CONTRACT), nonce: "0x1" };
		const call = handler("giano_signUserOperation", [operation], context);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		// The consent screen shows what the dApp sent.
		expect(pendingOf(requests, "sign").params).toEqual([operation]);
		pendingOf(requests).approve();
		await expect(call).resolves.toBe("result:giano_signUserOperation");
		// The provider gets the sender, so it refuses if its account changes before it signs.
		const forwarded = calls.find(
			(entry) => entry.method === "giano_signUserOperation",
		);
		expect(forwarded?.params).toEqual([{ ...operation, sender: ACCOUNT }]);
	});

	it("shows the calls a user operation to sign makes, decoded from its callData", async () => {
		const OTHER: Address = "0x4444444444444444444444444444444444444444";
		const { handler, requests, calls, context } = harness();
		const callData = encodeFunctionData({
			abi: gianoSmartWalletAbi,
			functionName: "executeBatch",
			args: [
				[
					{ target: DAPP_CONTRACT, value: 0n, data: "0x1234" },
					{ target: OTHER, value: 5n, data: "0x" },
				],
			],
		});
		const call = handler(
			"giano_signUserOperation",
			[{ sender: ACCOUNT, callData }],
			context,
		);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		expect(requests.current).toMatchObject({ kind: "sign" });
		expect(pendingOf(requests, "sign").calls).toEqual([
			{ to: DAPP_CONTRACT, value: "0x0", data: "0x1234" },
			{ to: OTHER, value: "0x5", data: "0x" },
		]);
		pendingOf(requests).reject();
		await expect(call).rejects.toMatchObject({
			code: RPC_ERRORS.USER_REJECTED,
		});
		expect(calls.map((entry) => entry.method)).not.toContain(
			"giano_signUserOperation",
		);
	});

	it("refuses a user operation to sign with more calls than a batch takes, before consent", async () => {
		const { handler, requests, calls, context } = harness();
		const callData = executeBatch(
			Array.from({ length: MAX_BATCH_CALLS + 1 }, () => ({
				target: DAPP_CONTRACT,
				data: "0x" as Hex,
			})),
		);
		await expect(
			handler(
				"giano_signUserOperation",
				[{ sender: ACCOUNT, callData }],
				context,
			),
		).rejects.toMatchObject({
			code: RPC_ERRORS.INVALID_PARAMS,
			message: expect.stringContaining(`at most ${MAX_BATCH_CALLS} calls`),
		});
		expect(requests.current).toBeNull();
		expect(calls.map((entry) => entry.method)).not.toContain(
			"giano_signUserOperation",
		);
	});

	it.each([
		["another account", "0x4444444444444444444444444444444444444444"],
		["null", null],
		["a String object", new String(ACCOUNT)],
	])(
		"refuses a user operation to sign whose sender is %s, before consent",
		async (_name, sender) => {
			const { handler, requests, calls, context } = harness();
			await expect(
				handler(
					"giano_signUserOperation",
					[{ sender, callData: execute(DAPP_CONTRACT) }],
					context,
				),
			).rejects.toMatchObject({
				code: RPC_ERRORS.UNAUTHORIZED,
				message: expect.stringContaining("sender"),
			});
			expect(requests.current).toBeNull();
			expect(calls.map((entry) => entry.method)).not.toContain(
				"giano_signUserOperation",
			);
		},
	);

	it("refuses after consent when the account is gone", async () => {
		const { handler, requests, calls, context, setAccount } = harness();
		const call = handler(
			"eth_sendTransaction",
			[{ to: DAPP_CONTRACT, data: "0x" }],
			context,
		);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		setAccount(null);
		pendingOf(requests).approve();
		await expect(call).rejects.toMatchObject({
			code: RPC_ERRORS.DISCONNECTED,
		});
		expect(calls.map((entry) => entry.method)).not.toContain(
			"eth_sendTransaction",
		);
	});

	it("forwards a deploy-only user operation (callData 0x)", async () => {
		const { handler, requests, context } = harness();
		await expect(
			handler(
				"giano_sendSignedUserOperation",
				[{ sender: ACCOUNT, callData: "0x" }],
				context,
			),
		).resolves.toBe("result:giano_sendSignedUserOperation");
		expect(requests.current).toBeNull();
	});

	it.each([
		[
			"eth_sendTransaction to another contract",
			"eth_sendTransaction",
			[{ to: DAPP_CONTRACT, data: "0x" }],
			"transaction",
		],
		[
			"a value-only eth_sendTransaction to the account",
			"eth_sendTransaction",
			[{ to: ACCOUNT, value: "0x0" }],
			"transaction",
		],
		[
			"giano_signUserOperation with a value-only execute to the account",
			"giano_signUserOperation",
			[{ sender: ACCOUNT, callData: execute(ACCOUNT) }],
			"sign",
		],
	])("still asks consent for %s", async (_name, method, params, kind) => {
		const { handler, requests, context } = harness();
		const call = handler(method, params, context);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		expect(requests.current).toMatchObject({ kind, method });
		pendingOf(requests).approve();
		await expect(call).resolves.toBe(`result:${method}`);
	});
});
