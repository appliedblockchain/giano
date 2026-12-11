import { gianoSmartWalletAbi } from "@appliedblockchain/giano-contracts";
import { type Address, encodeFunctionData, type Hex } from "viem";
import { describe, expect, it } from "vitest";
import { checkSelfCall, OPERATION_METHODS } from "../src/self-calls";

const ACCOUNT: Address = "0x1111111111111111111111111111111111111111";
const TOKEN: Address = "0x2222222222222222222222222222222222222222";
const ADD_OWNER: Hex = encodeFunctionData({
	abi: gianoSmartWalletAbi,
	functionName: "addOwnerAddress",
	args: ["0x3333333333333333333333333333333333333333"],
});

/** A wallet_sendCalls request with these calls. */
const batch = (calls: unknown) => [
	{ version: "2.0.0", chainId: "0x7a69", atomicRequired: true, calls },
];

describe("checkSelfCall: wallet_sendCalls", () => {
	it("is an operation method", () => {
		expect(OPERATION_METHODS.has("wallet_sendCalls")).toBe(true);
	});

	it("finds a calldata self-call anywhere in the batch", () => {
		for (const calls of [
			[{ to: ACCOUNT, data: ADD_OWNER }],
			[
				{ to: TOKEN, data: "0x095ea7b3" },
				{ to: ACCOUNT, data: ADD_OWNER },
			],
			[
				{ to: TOKEN, data: "0x095ea7b3" },
				{ to: `0x${ACCOUNT.slice(2).toUpperCase()}`, data: ADD_OWNER },
				{ to: TOKEN, value: "0x1" },
			],
		]) {
			expect(checkSelfCall("wallet_sendCalls", batch(calls), ACCOUNT)).toBe(
				"self-call",
			);
		}
	});

	it("allows a batch of calls to other contracts", () => {
		expect(
			checkSelfCall(
				"wallet_sendCalls",
				batch([
					{ to: TOKEN, data: "0x095ea7b3" },
					{ to: TOKEN, value: "0x5", data: "0xabcdef01" },
				]),
				ACCOUNT,
			),
		).toBe("none");
	});

	it("allows a value-only transfer to the account: it carries no calldata", () => {
		for (const call of [
			{ to: ACCOUNT, value: "0x1" },
			{ to: ACCOUNT, value: "0x1", data: "0x" },
			{ to: ACCOUNT, data: undefined },
		]) {
			expect(
				checkSelfCall(
					"wallet_sendCalls",
					batch([{ to: TOKEN, data: "0x095ea7b3" }, call]),
					ACCOUNT,
				),
			).toBe("none");
		}
	});

	it("cannot read a request whose calls are malformed", () => {
		for (const params of [
			undefined,
			{},
			[],
			[null],
			["0x"],
			new Set(batch([{ to: TOKEN }])),
			batch(undefined),
			batch(null),
			batch("0x"),
			batch({ 0: { to: ACCOUNT, data: ADD_OWNER } }),
			batch([null]),
			batch([[{ to: ACCOUNT, data: ADD_OWNER }]]),
			batch([{ to: new String(ACCOUNT), data: ADD_OWNER }]),
			batch([{ to: ACCOUNT, data: { toString: () => ADD_OWNER } }]),
		]) {
			expect(checkSelfCall("wallet_sendCalls", params, ACCOUNT)).toBe(
				"unreadable",
			);
		}
	});
});
