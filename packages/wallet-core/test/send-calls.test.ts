import { describe, expect, it } from "vitest";
import {
	checkSendCallsRequest,
	MAX_BATCH_CALLS,
	SEND_CALLS_ERRORS,
	SendCallsRequestError,
} from "../src/send-calls";

const ACCOUNT = "0x00000000000000000000000000000000000ACc01";
const TOKEN = "0x1111111111111111111111111111111111111111";
const ESCROW = "0x2222222222222222222222222222222222222222";
const context = { chainId: 31337, account: ACCOUNT };

const request = (overrides: Record<string, unknown> = {}) => [
	{
		version: "2.0.0",
		chainId: "0x7a69",
		from: ACCOUNT,
		atomicRequired: true,
		calls: [
			{ to: TOKEN, data: "0x095ea7b3" },
			{ to: ESCROW, value: "0x5", data: "0xabcdef01" },
		],
		...overrides,
	},
];

/** The code the checker refuses `params` with. Fails when it does not refuse. */
function refusal(params: unknown): number {
	try {
		checkSendCallsRequest(params, context);
	} catch (error) {
		expect(error).toBeInstanceOf(SendCallsRequestError);
		return (error as SendCallsRequestError).code;
	}
	throw new Error("the request was accepted");
}

describe("checkSendCallsRequest", () => {
	it("returns the calls in order, with every field filled in", () => {
		expect(checkSendCallsRequest(request(), context)).toEqual([
			{ to: TOKEN, value: "0x0", data: "0x095ea7b3" },
			{ to: ESCROW, value: "0x5", data: "0xabcdef01" },
		]);
	});

	it("accepts a request as viem sends it: absent fields present as undefined", () => {
		expect(
			checkSendCallsRequest(
				request({
					atomicRequired: false,
					capabilities: undefined,
					id: undefined,
					from: undefined,
					calls: [{ to: TOKEN, data: undefined, value: undefined }],
				}),
				context,
			),
		).toEqual([{ to: TOKEN, value: "0x0", data: "0x" }]);
	});

	it("accepts either value of atomicRequired, and the connected account in any case", () => {
		for (const atomicRequired of [true, false, undefined]) {
			expect(
				checkSendCallsRequest(
					request({ atomicRequired, from: ACCOUNT.toLowerCase() }),
					context,
				),
			).toHaveLength(2);
		}
	});

	it("writes a value canonically", () => {
		expect(
			checkSendCallsRequest(
				request({ calls: [{ to: TOKEN, value: "0x000a" }] }),
				context,
			),
		).toEqual([{ to: TOKEN, value: "0xa", data: "0x" }]);
	});

	it("refuses anything that is not [{ … }] (-32602)", () => {
		for (const params of [
			undefined,
			null,
			{},
			[],
			[null],
			["0x"],
			[[]],
			new Set(request()),
		]) {
			expect(refusal(params)).toBe(SEND_CALLS_ERRORS.INVALID_PARAMS);
		}
	});

	it("refuses a version other than 2.0.0 (-32602)", () => {
		expect(refusal(request({ version: "1.0" }))).toBe(-32602);
		expect(refusal(request({ version: undefined }))).toBe(-32602);
	});

	it("refuses another chain (5710), and a chain id that is not hex (-32602)", () => {
		expect(refusal(request({ chainId: "0x1" }))).toBe(5710);
		expect(refusal(request({ chainId: 31337 }))).toBe(-32602);
		expect(refusal(request({ chainId: undefined }))).toBe(-32602);
		expect(refusal(request({ chainId: "31337" }))).toBe(-32602);
	});

	it("refuses a from that is not the connected account (4100)", () => {
		expect(refusal(request({ from: ESCROW }))).toBe(4100);
		expect(refusal(request({ from: 1 }))).toBe(-32602);
	});

	it("refuses an empty batch (-32602) and one over the limit (5740)", () => {
		const call = { to: TOKEN, data: "0x095ea7b3" };
		expect(refusal(request({ calls: [] }))).toBe(-32602);
		expect(
			refusal(request({ calls: Array(MAX_BATCH_CALLS + 1).fill(call) })),
		).toBe(5740);
		expect(
			checkSendCallsRequest(
				request({ calls: Array(MAX_BATCH_CALLS).fill(call) }),
				context,
			),
		).toHaveLength(MAX_BATCH_CALLS);
		expect(MAX_BATCH_CALLS).toBe(10);
	});

	it("refuses calls that are not a list of objects (-32602)", () => {
		expect(refusal(request({ calls: undefined }))).toBe(-32602);
		expect(refusal(request({ calls: { 0: { to: TOKEN } } }))).toBe(-32602);
		expect(refusal(request({ calls: [null] }))).toBe(-32602);
		expect(refusal(request({ calls: ["0x"] }))).toBe(-32602);
	});

	it("refuses a call with no to: a contract creation (-32602)", () => {
		expect(
			refusal(request({ calls: [{ to: TOKEN }, { data: "0x6080" }] })),
		).toBe(-32602);
		expect(refusal(request({ calls: [{ to: null, data: "0x6080" }] }))).toBe(
			-32602,
		);
	});

	it("refuses a to, value or data it cannot read (-32602)", () => {
		expect(refusal(request({ calls: [{ to: "0x1234" }] }))).toBe(-32602);
		expect(refusal(request({ calls: [{ to: new String(TOKEN) }] }))).toBe(
			-32602,
		);
		expect(refusal(request({ calls: [{ to: TOKEN, value: 5n }] }))).toBe(
			-32602,
		);
		expect(refusal(request({ calls: [{ to: TOKEN, value: "5" }] }))).toBe(
			-32602,
		);
		expect(refusal(request({ calls: [{ to: TOKEN, value: "0x" }] }))).toBe(
			-32602,
		);
		expect(refusal(request({ calls: [{ to: TOKEN, data: "0xabc" }] }))).toBe(
			-32602,
		);
		expect(refusal(request({ calls: [{ to: TOKEN, data: "abcd" }] }))).toBe(
			-32602,
		);
	});

	it("refuses an application-chosen id (-32602)", () => {
		expect(refusal(request({ id: "my-batch-1" }))).toBe(-32602);
		expect(refusal(request({ id: "" }))).toBe(-32602);
	});

	it("refuses a required capability, on the request or on a call (5700)", () => {
		const paymasterService = { url: "https://paymaster.example" };
		expect(refusal(request({ capabilities: { paymasterService } }))).toBe(5700);
		expect(
			refusal(
				request({
					capabilities: {
						paymasterService: { ...paymasterService, optional: false },
					},
				}),
			),
		).toBe(5700);
		expect(
			refusal(
				request({
					calls: [
						{ to: TOKEN },
						{ to: ESCROW, capabilities: { paymasterService } },
					],
				}),
			),
		).toBe(5700);
		expect(refusal(request({ capabilities: { somethingNew: true } }))).toBe(
			5700,
		);
		expect(refusal(request({ capabilities: [] }))).toBe(-32602);
	});

	it("ignores a capability marked optional, on the request and on a call", () => {
		const optional = { url: "https://paymaster.example", optional: true };
		expect(
			checkSendCallsRequest(
				request({
					capabilities: { paymasterService: optional, flowControl: optional },
					calls: [
						{ to: TOKEN, capabilities: { paymasterService: optional } },
						{ to: ESCROW, value: "0x1" },
					],
				}),
				context,
			),
		).toEqual([
			{ to: TOKEN, value: "0x0", data: "0x" },
			{ to: ESCROW, value: "0x1", data: "0x" },
		]);
	});

	it("names the first thing wrong, in the order a wallet reports it", () => {
		// The chain before the account, the account before the size, the size before the calls.
		expect(refusal(request({ chainId: "0x1", from: ESCROW, calls: [] }))).toBe(
			5710,
		);
		expect(refusal(request({ from: ESCROW, calls: [] }))).toBe(4100);
		expect(
			refusal(
				request({
					calls: Array(MAX_BATCH_CALLS + 1).fill({ to: TOKEN }),
					id: "x",
				}),
			),
		).toBe(5740);
		expect(
			refusal(
				request({ id: "x", capabilities: { paymasterService: { url: "" } } }),
			),
		).toBe(-32602);
	});
});
