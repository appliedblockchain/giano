/** The sign-out handle a connected application gets (openspec app-sign-out). */
import {
	NOT_CONNECTED_REASON,
	RPC_ERRORS,
} from "@appliedblockchain/giano-wallet-transport";
import { describe, expect, it, vi } from "vitest";
import { createConnectionGrants } from "../../src/grants";
import { createHostRequestHandler } from "../../src/host";
import { createRequestStore } from "../../src/requests";
import type { WalletRuntime } from "../../src/runtimes";

const DAPP = "https://app.test";

function harness({ connected }: { connected: boolean }) {
	const getSignOutHandle = vi.fn(
		async (): Promise<string | null> => "handle-1",
	);
	const request = vi.fn();
	const runtime = {
		chainId: 31337,
		chainName: "Chain 31337",
		injection: { getSignOutHandle, isWalletApiUrl: () => true },
		provider: { on: () => {}, request },
	} as unknown as WalletRuntime;
	const requests = createRequestStore();
	const grants = createConnectionGrants(null);
	if (connected) grants.grant(DAPP);
	const handler = createHostRequestHandler({
		runtimes: {
			servedChainIds: [31337],
			runtimeFor: () => runtime,
			descriptorFor: () => ({}) as never,
		},
		requests,
		grants,
	});
	const ask = () =>
		handler("giano_getSignOutHandle", undefined, {
			dappOrigin: DAPP,
			chainId: 31337,
		});
	return { ask, getSignOutHandle, request, requests };
}

describe("giano_getSignOutHandle", () => {
	it("gives a connected application the handle, with no screen and nothing asked of the provider", async () => {
		const { ask, request, requests } = harness({ connected: true });
		await expect(ask()).resolves.toBe("handle-1");
		expect(requests.current).toBeNull();
		expect(request).not.toHaveBeenCalled();
	});

	it("gives none when the wallet has none", async () => {
		const { ask, getSignOutHandle } = harness({ connected: true });
		getSignOutHandle.mockResolvedValue(null);
		await expect(ask()).resolves.toBeNull();
	});

	it("answers with an error, not with none, when it could not be read", async () => {
		const { ask, getSignOutHandle } = harness({ connected: true });
		getSignOutHandle.mockRejectedValue(new Error("wallet-api is down"));
		await expect(ask()).rejects.toMatchObject({ code: RPC_ERRORS.INTERNAL });
	});

	it("refuses an application the user has not connected, without asking wallet-api", async () => {
		const { ask, getSignOutHandle } = harness({ connected: false });
		await expect(ask()).rejects.toMatchObject({
			code: RPC_ERRORS.UNAUTHORIZED,
			data: { reason: NOT_CONNECTED_REASON },
		});
		expect(getSignOutHandle).not.toHaveBeenCalled();
	});
});
