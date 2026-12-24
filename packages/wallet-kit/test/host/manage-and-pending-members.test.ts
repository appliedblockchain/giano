import { RPC_ERRORS } from "@appliedblockchain/giano-wallet-transport";
import { describe, expect, it, vi } from "vitest";
import { pendingOf } from "../helpers";
import { DAPP, harness, screensWithout } from "../support/host-harness";

describe("giano_openWalletManagement (WM-54, WM-55)", () => {
	it("refuses parameters from the application (WM-39)", async () => {
		const { handler, context } = harness();
		await expect(
			handler("giano_openWalletManagement", [{ preselect: "x" }], context),
		).rejects.toMatchObject({
			code: RPC_ERRORS.UNSUPPORTED_METHOD,
		});
	});

	it("surfaces a manage request and returns nothing to the dApp (WM-40)", async () => {
		const { handler, requests, context } = harness();
		const call = handler("giano_openWalletManagement", [], context);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		expect(requests.current).toMatchObject({ kind: "manage" });
		// Nothing of the application's is on the request, and closing is its only action.
		expect(requests.current).not.toHaveProperty("params");
		expect(requests.current).not.toHaveProperty("approve");
		expect(requests.current).not.toHaveProperty("reject");
		pendingOf(requests, "manage").close(); // the user closed the management view
		await expect(call).resolves.toBeNull();
	});
});

describe("giano_reviewPendingMembers (openspec pending-members-screen)", () => {
	it("refuses parameters, an invite id included (WM-39)", async () => {
		const { handler, requests, context } = harness();
		await expect(
			handler("giano_reviewPendingMembers", [{ id: "invite-1" }], context),
		).rejects.toMatchObject({ code: RPC_ERRORS.UNSUPPORTED_METHOD });
		expect(requests.current).toBeNull();
	});

	it("opens its own screen for a signed-out user of an app that is not connected, and returns nothing (WM-40)", async () => {
		const { handler, requests, context } = harness(31337, {
			connected: false,
		});
		const call = handler("giano_reviewPendingMembers", undefined, context);
		await vi.waitFor(() => expect(requests.current).not.toBeNull());
		expect(requests.current).toMatchObject({
			kind: "pending-members",
			dappOrigin: DAPP,
		});
		expect(requests.current).not.toHaveProperty("params");
		pendingOf(requests, "pending-members").close(); // the user closed the screen
		await expect(call).resolves.toBeNull();
	});

	it("is unsupported in a wallet that has no such screen, and shows nothing", async () => {
		const { handler, requests, context } = harness(31337, {
			screens: screensWithout("pending-members"),
		});
		await expect(
			handler("giano_reviewPendingMembers", undefined, context),
		).rejects.toMatchObject({
			code: RPC_ERRORS.UNSUPPORTED_METHOD,
			message: expect.stringContaining("giano_openWalletManagement"),
		});
		expect(requests.current).toBeNull();
	});
});
