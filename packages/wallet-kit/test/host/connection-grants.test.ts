import {
	isNotConnectedError,
	NOT_CONNECTED_REASON,
	RPC_ERRORS,
} from "@appliedblockchain/giano-wallet-transport";
import { describe, expect, it, type Mock, vi } from "vitest";
import { createConnectionGrants } from "../../src/grants";
import { createHostRequestHandler } from "../../src/host";
import { createRequestStore } from "../../src/requests";
import { pendingOf } from "../helpers";
import {
	ACCOUNT,
	ADD_OWNER,
	DAPP,
	DAPP_CALL,
	harness,
	hostRuntime,
} from "../support/host-harness";

describe("connection grants (WK-34)", () => {
	const ACCOUNT_METHODS = [
		"eth_sendTransaction",
		"wallet_sendCalls",
		"personal_sign",
		"eth_sign",
		"eth_signTypedData_v4",
		"giano_signUserOperation",
		"giano_signedCall",
		"giano_prepareUserOperation",
		"giano_sendSignedUserOperation",
	];

	it("refuses giano_restoreAccount from an application, connected or not", async () => {
		for (const connected of [true, false]) {
			const { handler, calls, context } = harness(31337, {
				account: false,
				connected,
			});
			await expect(
				handler("giano_restoreAccount", [], context),
			).rejects.toMatchObject({ code: RPC_ERRORS.UNSUPPORTED_METHOD });
			expect(calls).toEqual([]);
		}
	});

	it("answers eth_accounts with [] to an origin with no grant, without touching the provider", async () => {
		const { handler, calls, context } = harness(31337, { connected: false });
		await expect(handler("eth_accounts", [], context)).resolves.toEqual([]);
		expect(calls).toEqual([]);
	});

	it("forwards eth_accounts to the provider for a connected origin", async () => {
		const { handler, context } = harness();
		await expect(handler("eth_accounts", [], context)).resolves.toBe(
			"result:eth_accounts",
		);
	});

	it.each(ACCOUNT_METHODS)(
		"refuses %s with 4100 for an origin with no grant: no restore, no consent, no provider call",
		async (method) => {
			const sendEvent = vi.fn();
			const { runtime, calls } = hostRuntime(31337, { account: false });
			const requests = createRequestStore();
			const handler = createHostRequestHandler({
				runtimes: {
					servedChainIds: [31337],
					runtimeFor: () => runtime,
					descriptorFor: () => ({}) as never,
				},
				requests,
				grants: createConnectionGrants(null),
				sendEvent,
			});
			await expect(
				handler(method, [{}], { dappOrigin: DAPP, chainId: 31337 }),
			).rejects.toMatchObject({
				code: RPC_ERRORS.UNAUTHORIZED,
				data: { reason: NOT_CONNECTED_REASON },
			});
			expect(calls).toEqual([]);
			expect(requests.current).toBeNull();
			// The event relay is not even wired, so no accountsChanged can reach the origin.
			expect(runtime.provider.on).not.toHaveBeenCalled();
			expect(sendEvent).not.toHaveBeenCalled();
		},
	);

	it("marks only the no-grant 4100, so a refused self-call does not disconnect the dApp", async () => {
		const selfCall = [{ to: ACCOUNT, data: ADD_OWNER }];
		const refusal = (connected: boolean) =>
			harness(31337, { connected })
				.handler("eth_sendTransaction", selfCall, {
					dappOrigin: DAPP,
					chainId: 31337,
				})
				.catch((error: unknown) => error);
		const notConnected = await refusal(false);
		const refusedSelfCall = await refusal(true);
		expect(notConnected).toMatchObject({ code: RPC_ERRORS.UNAUTHORIZED });
		expect(refusedSelfCall).toMatchObject({ code: RPC_ERRORS.UNAUTHORIZED });
		expect(isNotConnectedError(notConnected)).toBe(true);
		expect(isNotConnectedError(refusedSelfCall)).toBe(false);
	});

	it("records the grant when the user approves eth_requestAccounts, for that origin only", async () => {
		const { handler, requests, grants, context } = harness(31337, {
			connected: false,
		});
		const call = handler("eth_requestAccounts", [], context);
		pendingOf(requests).approve();
		await expect(call).resolves.toEqual(["0xabc"]);
		expect(grants.has(DAPP)).toBe(true);

		await expect(
			handler("giano_prepareUserOperation", DAPP_CALL, context),
		).resolves.toBe("result:giano_prepareUserOperation");
		await expect(
			handler("giano_prepareUserOperation", DAPP_CALL, {
				...context,
				dappOrigin: "https://other.test",
			}),
		).rejects.toMatchObject({ code: RPC_ERRORS.UNAUTHORIZED });
	});

	it("records no grant when the user rejects the connect", async () => {
		const { handler, requests, grants, context } = harness(31337, {
			connected: false,
		});
		const call = handler("eth_requestAccounts", [], context);
		pendingOf(requests).reject();
		await expect(call).rejects.toMatchObject({
			code: RPC_ERRORS.USER_REJECTED,
		});
		expect(grants.has(DAPP)).toBe(false);
	});

	it("records no grant when the approved connect establishes no account", async () => {
		const { handler, requests, grants, context } = harness(31337, {
			connected: false,
			connectResult: [],
		});
		const call = handler("eth_requestAccounts", [], context);
		pendingOf(requests).approve();
		await expect(call).resolves.toEqual([]);
		expect(grants.has(DAPP)).toBe(false);
	});

	it("drops the grant on wallet_revokePermissions", async () => {
		const { handler, grants, context } = harness();
		await handler("wallet_revokePermissions", [{ eth_accounts: {} }], context);
		expect(grants.has(DAPP)).toBe(false);
		await expect(
			handler("giano_prepareUserOperation", DAPP_CALL, context),
		).rejects.toMatchObject({ code: RPC_ERRORS.UNAUTHORIZED });
	});

	it("answers -32603 and keeps refusing the origin when the storage refuses the revoke", async () => {
		const saved = new Map([[`giano:connection-grant:${DAPP}`, "x"]]);
		const storage = {
			getItem: (key: string) => saved.get(key) ?? null,
			setItem: (key: string, value: string) => {
				saved.set(key, value);
			},
			removeItem: () => {
				throw new Error("SecurityError");
			},
		};
		const { runtime } = hostRuntime(31337);
		const handler = createHostRequestHandler({
			runtimes: {
				servedChainIds: [31337],
				runtimeFor: () => runtime,
				descriptorFor: () => ({}) as never,
			},
			requests: createRequestStore(),
			grants: createConnectionGrants(storage),
		});
		const context = { dappOrigin: DAPP, chainId: 31337 };
		await expect(
			handler("wallet_revokePermissions", [{ eth_accounts: {} }], context),
		).rejects.toMatchObject({ code: RPC_ERRORS.INTERNAL });
		await expect(
			handler("giano_prepareUserOperation", DAPP_CALL, context),
		).rejects.toMatchObject({ code: RPC_ERRORS.UNAUTHORIZED });
	});

	it.each([
		["giano_prepareUserOperation", DAPP_CALL],
		["personal_sign", ["0x68690a", ACCOUNT]],
	])(
		"refuses %s with the marked 4100 when another popup revokes the origin during the restore",
		async (method, params) => {
			const { handler, requests, context, runtime, grants, setAccount } =
				harness(31337, { account: false });
			const request = runtime.provider.request as unknown as Mock;
			request.mockImplementationOnce(async () => {
				// giano_restoreAccount: the revoke lands while it runs.
				grants.revoke(DAPP);
				setAccount(ACCOUNT);
				return undefined;
			});
			const error = await handler(method, params, context).catch(
				(caught: unknown) => caught,
			);
			expect(isNotConnectedError(error)).toBe(true);
			expect(request).toHaveBeenCalledTimes(1); // the restore only
			expect(requests.current).toBeNull(); // no consent shown
		},
	);

	it("refuses the request with the marked 4100 when another popup revokes the origin during consent", async () => {
		const { handler, requests, calls, context, grants } = harness();
		const call = handler("personal_sign", ["0x68690a", ACCOUNT], context);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		grants.revoke(DAPP);
		pendingOf(requests).approve();
		const error = await call.catch((caught: unknown) => caught);
		expect(isNotConnectedError(error)).toBe(true);
		expect(calls.map((entry) => entry.method)).not.toContain("personal_sign");
	});

	it("answers -32603 and records no grant when the storage refuses the connect", async () => {
		const storage = {
			getItem: () => null,
			setItem: () => {
				throw new Error("QuotaExceededError");
			},
			removeItem: () => undefined,
		};
		const { runtime, emit } = hostRuntime(31337);
		const requests = createRequestStore();
		const grants = createConnectionGrants(storage);
		const sendEvent = vi.fn();
		const handler = createHostRequestHandler({
			runtimes: {
				servedChainIds: [31337],
				runtimeFor: () => runtime,
				descriptorFor: () => ({}) as never,
			},
			requests,
			grants,
			sendEvent,
		});
		const context = { dappOrigin: DAPP, chainId: 31337 };
		const call = handler("eth_requestAccounts", [], context);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		pendingOf(requests).approve();
		await expect(call).rejects.toMatchObject({ code: RPC_ERRORS.INTERNAL });
		expect(grants.has(DAPP)).toBe(false);
		emit("accountsChanged", ["0xabc"]);
		expect(sendEvent).not.toHaveBeenCalledWith(
			"accountsChanged",
			expect.anything(),
		);
	});

	it("does not relay accountsChanged to an origin with no grant that signs in from the management view", async () => {
		const { handler, requests, context, emit, sendEvent } = harness(31337, {
			connected: false,
		});
		const call = handler("giano_openWalletManagement", [], context);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		// Sign in from the management view: the provider emits the address.
		emit("accountsChanged", ["0xabc"]);
		emit("chainChanged", "0x7a69");
		pendingOf(requests, "manage").close();
		await expect(call).resolves.toBeNull();
		expect(sendEvent).not.toHaveBeenCalledWith(
			"accountsChanged",
			expect.anything(),
		);
		expect(sendEvent).toHaveBeenCalledWith("chainChanged", "0x7a69");
	});

	it("relays accountsChanged once the origin holds a grant, and stops after a revoke", async () => {
		const { handler, requests, context, emit, sendEvent } = harness(31337, {
			connected: false,
		});
		const call = handler("eth_requestAccounts", [], context);
		pendingOf(requests).approve();
		await expect(call).resolves.toEqual(["0xabc"]);
		// The connect emitted before the grant existed, so that event was dropped.
		expect(sendEvent).not.toHaveBeenCalled();

		emit("accountsChanged", ["0xdef"]);
		expect(sendEvent).toHaveBeenCalledWith("accountsChanged", ["0xdef"]);

		sendEvent.mockClear();
		await handler("wallet_revokePermissions", [{ eth_accounts: {} }], context);
		emit("accountsChanged", ["0xdef"]);
		expect(sendEvent).not.toHaveBeenCalled();
	});
});
