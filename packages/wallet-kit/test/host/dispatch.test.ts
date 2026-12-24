import {
	RPC_ERRORS,
	WALLET_METHOD_TABLE,
} from "@appliedblockchain/giano-wallet-transport";
import { describe, expect, it } from "vitest";
import { pendingOf } from "../helpers";
import { DAPP, DAPP_CALL, dappUserOp, harness } from "../support/host-harness";

describe("how the host hands a request to the handler of its family", () => {
	// The connect has a handler of its own, which makes none of the checks of an account or an
	// operation method. That holds only while the table says the connect is neither.
	it("holds the method table to what the connect's own handler assumes", () => {
		expect(WALLET_METHOD_TABLE.eth_requestAccounts).toMatchObject({
			consent: null,
			account: false,
			operation: false,
			internal: false,
		});
	});

	it("answers a guard's refusal as a rejected promise, never a thrown error", () => {
		const { handler, context } = harness();
		let answer: Promise<unknown> | undefined;
		expect(() => {
			answer = handler("wallet_switchEthereumChain", [], context);
		}).not.toThrow();
		return expect(answer).rejects.toMatchObject({
			code: RPC_ERRORS.UNSUPPORTED_METHOD,
		});
	});

	it("calls the provider in the same turn as the grant check, for a method with no consent", () => {
		const { handler, calls, context } = harness();
		const call = handler("giano_prepareUserOperation", DAPP_CALL, context);
		// Nothing was awaited: the request has already reached the provider.
		expect(calls.map((entry) => entry.method)).toEqual([
			"giano_prepareUserOperation",
		]);
		return expect(call).resolves.toBe("result:giano_prepareUserOperation");
	});

	it("calls the provider one step after the approval, with the checks made again in between", async () => {
		const { handler, requests, calls, context } = harness();
		const call = handler("giano_signUserOperation", [dappUserOp()], context);
		expect(requests.current).toMatchObject({ kind: "sign" });
		expect(calls).toEqual([]);
		pendingOf(requests).approve();
		// One step for the approval to reach the handler; the provider call follows with no other.
		await Promise.resolve();
		expect(calls.map((entry) => entry.method)).toEqual([
			"giano_signUserOperation",
		]);
		await expect(call).resolves.toBe("result:giano_signUserOperation");
	});

	it("sees a revoke made while the user decides, at the moment of the approval", async () => {
		const { handler, requests, calls, context, grants } = harness();
		const call = handler("giano_signUserOperation", [dappUserOp()], context);
		grants.revoke(DAPP);
		pendingOf(requests).approve();
		await expect(call).rejects.toMatchObject({
			code: RPC_ERRORS.UNAUTHORIZED,
		});
		expect(calls).toEqual([]);
	});
});
