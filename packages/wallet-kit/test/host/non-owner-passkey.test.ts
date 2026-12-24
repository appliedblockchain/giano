import { GianoAccountOwnerError } from "@appliedblockchain/giano-wallet-core";
import {
	NOT_AN_OWNER_REASON,
	RPC_ERRORS,
} from "@appliedblockchain/giano-wallet-transport";
import { describe, expect, it, vi } from "vitest";
import { pendingOf } from "../helpers";
import { DAPP, harness } from "../support/host-harness";

describe("a passkey that is not an owner on the session's chain (QA-1 bug 5)", () => {
	it("tells the user on the wallet's screen, then answers 4100 with a typed reason", async () => {
		const { handler, requests, context, grants } = harness(31337, {
			connected: false,
			connectError: new GianoAccountOwnerError(
				"This passkey is not an owner of the smart account 0x1111.",
			),
		});
		const call = handler("eth_requestAccounts", [], context);
		pendingOf(requests).approve();
		await vi.waitFor(() => expect(requests.current?.kind).toBe("refusal"));
		expect(requests.current).toMatchObject({
			chainName: "Chain 31337",
			notice: { reason: NOT_AN_OWNER_REASON },
		});
		pendingOf(requests, "refusal").close();
		await expect(call).rejects.toMatchObject({
			code: RPC_ERRORS.UNAUTHORIZED,
			data: { reason: NOT_AN_OWNER_REASON },
		});
		expect(grants.has(DAPP)).toBe(false);
	});

	it("announces the refusal to the application before the screen, so a closed window still ends as 4100", async () => {
		const { handler, requests, context } = harness(31337, {
			connected: false,
			connectError: new GianoAccountOwnerError(
				"This passkey is not an owner of the smart account 0x1111.",
			),
		});
		const announced: unknown[] = [];
		const call = handler("eth_requestAccounts", [], {
			...context,
			announceError: (error: unknown) => {
				// The refusal screen is not up yet when the application is told.
				expect(requests.current?.kind).not.toBe("refusal");
				announced.push(error);
			},
		});
		pendingOf(requests).approve();
		await vi.waitFor(() => expect(requests.current?.kind).toBe("refusal"));
		expect(announced).toMatchObject([
			{ code: RPC_ERRORS.UNAUTHORIZED, data: { reason: NOT_AN_OWNER_REASON } },
		]);
		pendingOf(requests, "refusal").close();
		await expect(call).rejects.toMatchObject({ code: RPC_ERRORS.UNAUTHORIZED });
	});
});
