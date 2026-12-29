import { describe, expect, it, vi } from "vitest";
import { pendingOf } from "../helpers";
import { ACCOUNT, DAPP_CONTRACT, harness } from "../support/host-harness";

describe("the calls of an eth_sendTransaction consent", () => {
	it.each([
		[
			"a contract call",
			{ to: DAPP_CONTRACT, value: "0x0de0", data: "0xabcdef01" },
			{ to: DAPP_CONTRACT, value: "0xde0", data: "0xabcdef01" },
		],
		[
			"a plain transfer",
			{ to: DAPP_CONTRACT, value: "0x1" },
			{ to: DAPP_CONTRACT, value: "0x1", data: "0x" },
		],
		[
			"a bigint value",
			{ to: DAPP_CONTRACT, value: 255n },
			{ to: DAPP_CONTRACT, value: "0xff", data: "0x" },
		],
		[
			"a contract creation",
			{ data: "0x6080" },
			{ value: "0x0", data: "0x6080" },
		],
		["an empty request", {}, { value: "0x0", data: "0x" }],
	])("is one normalised call for %s", async (_name, transaction, expected) => {
		const { handler, requests, calls, context } = harness();
		const params = [transaction];
		const call = handler("eth_sendTransaction", params, context);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		expect(requests.current?.kind).toBe("transaction");
		expect(pendingOf(requests, "transaction").calls).toEqual([expected]);
		expect(pendingOf(requests, "transaction").params).toBe(params);
		pendingOf(requests).approve();
		await call;
		// Forwarded as the application sent it, as before.
		expect(
			calls.find((entry) => entry.method === "eth_sendTransaction")?.params,
		).toBe(params);
	});

	it.each([["lots"], [null], [{}], [1.5], [-1], ["-1"]])(
		"refuses a value that is not a non-negative number (%j) before any consent screen",
		async (value) => {
			const { handler, requests, calls, context } = harness();
			await expect(
				handler("eth_sendTransaction", [{ to: DAPP_CONTRACT, value }], context),
			).rejects.toMatchObject({ code: -32602 });
			expect(requests.current).toBeNull();
			expect(
				calls.find((entry) => entry.method === "eth_sendTransaction"),
			).toBeUndefined();
		},
	);

	it("carries no calls on a sign or connect consent", async () => {
		const { handler, requests, context } = harness();
		const call = handler("personal_sign", ["0x68690a", ACCOUNT], context);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		expect(pendingOf(requests, "sign").calls).toBeUndefined();
		pendingOf(requests).reject();
		await call.catch(() => undefined);
	});
});
