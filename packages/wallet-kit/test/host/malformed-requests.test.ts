import { RPC_ERRORS } from "@appliedblockchain/giano-wallet-transport";
import { describe, expect, it, vi } from "vitest";
import { pendingOf } from "../helpers";
import { DAPP_CONTRACT, harness } from "../support/host-harness";

describe("malformed requests (QA-1 bugs 1 and 2)", () => {
	it.each([
		["eth_sendTransaction", [{ to: "0x1234" }]],
		["eth_sendTransaction", [{ to: DAPP_CONTRACT, data: "hello" }]],
		["giano_signedCall", [{}]],
		["giano_signedCall", [{ to: DAPP_CONTRACT }]],
		["giano_signedCall", [{ to: "not-an-address", data: "0x12" }]],
	])("refuses %s %j with -32602 before any consent", async (method, params) => {
		const { handler, requests, context, calls } = harness();
		await expect(handler(method, params, context)).rejects.toMatchObject({
			code: RPC_ERRORS.INVALID_PARAMS,
		});
		expect(requests.current).toBeNull();
		expect(calls).toEqual([]);
	});

	it("lets a well-formed transaction through to consent", async () => {
		const { handler, requests, context } = harness();
		const call = handler(
			"eth_sendTransaction",
			[{ to: DAPP_CONTRACT, data: "0xabcd" }],
			context,
		);
		await vi.waitFor(() => expect(requests.current?.kind).toBe("transaction"));
		pendingOf(requests).approve();
		await expect(call).resolves.toBe("result:eth_sendTransaction");
	});
});
