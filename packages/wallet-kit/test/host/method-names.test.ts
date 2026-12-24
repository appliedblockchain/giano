import {
	RPC_ERRORS,
	WALLET_CHAIN_READ_METHODS,
	WALLET_METHOD_ALIASES,
} from "@appliedblockchain/giano-wallet-transport";
import { describe, expect, it } from "vitest";
import { pendingOf } from "../helpers";
import {
	DAPP_CALL,
	DAPP_CONTRACT,
	dappUserOp,
	harness,
} from "../support/host-harness";

/** Params each renamed method accepts, for a request that passes every check. */
const PARAMS: Record<string, unknown> = {
	giano_signedCall: [{ to: DAPP_CONTRACT, data: "0x12" }],
	giano_prepareUserOperation: DAPP_CALL,
	giano_signUserOperation: [dappUserOp()],
	giano_sendSignedUserOperation: [dappUserOp()],
	giano_waitForUserOperationReceipt: [`0x${"11".repeat(32)}`],
};

const ALIASES = Object.entries(WALLET_METHOD_ALIASES);

describe("the former method names (B7)", () => {
	it.each(ALIASES)(
		"%s gets the same screen, checks and answer as %s",
		async (former, current) => {
			const outcomes = [];
			for (const method of [current, former]) {
				const { handler, requests, calls, context } = harness();
				const call = handler(method, PARAMS[current], context);
				const screen = requests.current
					? {
							kind: requests.current.kind,
							method: requests.current.method,
							calls:
								"calls" in requests.current
									? requests.current.calls
									: undefined,
						}
					: null;
				if (requests.current) pendingOf(requests).approve();
				outcomes.push({
					screen,
					result: await call,
					reached: calls.map((entry) => entry.method),
				});
			}
			const [asCurrent, asFormer] = outcomes;
			expect(asFormer).toEqual(asCurrent);
			// The provider and the screen see the one name.
			expect(asFormer.reached).toEqual([current]);
			expect(asFormer.result).toBe(`result:${current}`);
			if (asFormer.screen) expect(asFormer.screen.method).toBe(current);
		},
	);

	it("asks consent for the former names of the two methods that sign", async () => {
		for (const former of ["eth_signUserOperation", "signed_eth_call"]) {
			const { handler, requests, calls, context } = harness();
			const call = handler(
				former,
				PARAMS[WALLET_METHOD_ALIASES[former]],
				context,
			);
			expect(requests.current).toMatchObject({ kind: "sign" });
			expect(calls).toEqual([]);
			pendingOf(requests).reject();
			await expect(call).rejects.toMatchObject({
				code: RPC_ERRORS.USER_REJECTED,
			});
			expect(calls).toEqual([]);
		}
	});

	it.each([
		"signed_eth_call",
		"eth_prepareUserOperation",
		"eth_signUserOperation",
		"eth_sendSignedUserOperation",
	])(
		"refuses %s from an origin that is not connected, as the method it stands for",
		async (former) => {
			const { handler, requests, calls, context } = harness(31337, {
				connected: false,
			});
			await expect(
				handler(former, PARAMS[WALLET_METHOD_ALIASES[former]], context),
			).rejects.toMatchObject({ code: RPC_ERRORS.UNAUTHORIZED });
			expect(requests.current).toBeNull();
			expect(calls).toEqual([]);
		},
	);

	it("refuses malformed params under a former name before consent, as under the new one", async () => {
		const { handler, requests, context } = harness();
		await expect(
			handler(
				"signed_eth_call",
				[{ to: "not-an-address", data: "0x12" }],
				context,
			),
		).rejects.toMatchObject({ code: RPC_ERRORS.INVALID_PARAMS });
		expect(requests.current).toBeNull();
	});

	it("refuses a self-call under a former name, as under the new one", async () => {
		const { handler, requests, calls, context, runtime } = harness();
		const account = runtime.provider.getSmartAccount()?.address;
		await expect(
			handler(
				"eth_prepareUserOperation",
				[[{ to: account, data: "0x12345678" }]],
				context,
			),
		).rejects.toMatchObject({ code: RPC_ERRORS.UNAUTHORIZED });
		expect(requests.current).toBeNull();
		expect(calls).toEqual([]);
	});
});

describe("a method name the wallet does not know (B7)", () => {
	it.each([
		"giano_somethingNew",
		"eth_sendRawTransaction",
		"eth_sendUserOperation",
		"debug_traceCall",
		"constructor",
	])(
		"refuses %s with 4200: no screen, and nothing reaches the provider or the node",
		async (method) => {
			for (const connected of [true, false]) {
				const { handler, requests, calls, context } = harness(31337, {
					connected,
				});
				await expect(handler(method, [], context)).rejects.toMatchObject({
					code: RPC_ERRORS.UNSUPPORTED_METHOD,
				});
				expect(requests.current).toBeNull();
				expect(calls).toEqual([]);
			}
		},
	);

	it("still forwards the listed chain reads, with no consent", async () => {
		for (const method of WALLET_CHAIN_READ_METHODS) {
			const { handler, requests, calls, context } = harness();
			await expect(handler(method, [], context)).resolves.toBe(
				`result:${method}`,
			);
			expect(requests.current).toBeNull();
			expect(calls.map((entry) => entry.method)).toEqual([method]);
		}
	});
});
