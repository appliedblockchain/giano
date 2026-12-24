import { describe, expect, it, vi } from "vitest";
import {
	KIT_MESSAGE_CODE,
	type ManagementFlow,
	type ManagementState,
} from "../../src/management/controller";
import {
	bytesA,
	flowIs,
	harness,
	keyB,
	settle,
} from "../support/management-harness";

/** The slot of a second-device addition once the new device has deposited its key. */
const filledSlot = {
	id: "slot-1",
	status: "filled",
	expiresAt: "2026-01-01T00:05:00Z",
	publicKey: keyB,
};

const fingerprintStep = (h: ReturnType<typeof harness>) =>
	h.controller.state.flow as Extract<
		ManagementFlow,
		{ step: "confirm-fingerprint" }
	>;

describe("what every management flow shares (B10)", () => {
	it("gives every step of a flow its type, its step and dismiss", async () => {
		const h = harness();
		const steps: ManagementFlow[] = [];
		h.controller.subscribe((state) => {
			if (state.flow) steps.push(state.flow);
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));
		fingerprintStep(h).approve();
		await settle(flowIs(h, "add", "done"));

		expect(new Set(steps.map((flow) => flow.step))).toEqual(
			new Set(["preparing", "confirm-fingerprint", "applying", "done"]),
		);
		for (const flow of steps) {
			expect(flow.type).toBe("add");
			expect(flow.dismiss).toBeTypeOf("function");
		}
		// Nothing leaves a flow under another name.
		for (const flow of steps) {
			expect(flow).not.toHaveProperty("cancel");
			expect(flow).not.toHaveProperty("back");
		}
		expect(h.controller).not.toHaveProperty("dismissFlow");
	});

	it("gives a sponsorship refusal a step and dismiss too, so a wallet with no view for it can leave", async () => {
		const h = harness({
			preflight: {
				state: "refused",
				reason: "wallet-management-not-sponsored",
				message: "off",
				ruleResults: [],
			},
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "refused"));
		const refused = h.controller.state.flow;
		expect(refused).toMatchObject({ type: "refused", step: "refused" });
		refused?.dismiss();
		expect(h.controller.state.flow).toBeNull();
		expect(h.controller.state.view).toBe("set");
	});

	it("puts the flow in the state every subscriber receives, and has no other way to read it", async () => {
		const h = harness();
		await h.controller.load();
		const seen: ManagementState[] = [];
		h.controller.subscribe((state) => seen.push(state));
		h.controller.startAddThisDevice();
		expect(seen.at(-1)).toMatchObject({
			view: "flow",
			flow: { type: "add", step: "preparing" },
		});
		expect(h.controller.state.flow).toBe(seen.at(-1)?.flow);
		expect(h.controller).not.toHaveProperty("flow");

		await settle(flowIs(h, "add", "confirm-fingerprint"));
		h.controller.state.flow?.dismiss();
		expect(seen.at(-1)).toMatchObject({ view: "set", flow: null });
	});

	it("dismiss while the claim code is shown ends the flow and cancels the pending addition", async () => {
		const h = harness();
		await h.controller.load();
		h.controller.startAddSecondDevice();
		await settle(flowIs(h, "add", "claim-code"));
		h.controller.state.flow?.dismiss();
		expect(h.controller.state.flow).toBeNull();
		expect(h.api.declinePendingAddition).toHaveBeenCalledTimes(1);
		// A cancel, not a mismatch: no WM-52 alert.
		expect(h.api.declinePendingAddition).toHaveBeenCalledWith(
			"slot-1",
			"cancelled",
		);
	});

	it("decline on the fingerprint step still records a fingerprint mismatch, which dismiss never does (WM-52)", async () => {
		const declined = harness();
		vi.mocked(declined.api.getPendingAddition).mockResolvedValue(
			filledSlot as never,
		);
		await declined.controller.load();
		declined.controller.startAddSecondDevice();
		await settle(flowIs(declined, "add", "confirm-fingerprint"));
		const step = fingerprintStep(declined);
		expect(step.decline).not.toBe(step.dismiss);
		step.decline();
		await settle(flowIs(declined, "add", "declined"));
		expect(declined.api.declinePendingAddition).toHaveBeenCalledTimes(1);
		expect(declined.api.declinePendingAddition).toHaveBeenCalledWith(
			"slot-1",
			"fingerprint-mismatch",
		);
		// Leaving the screen that says so declines nothing more: the slot is settled.
		declined.controller.state.flow?.dismiss();
		expect(declined.controller.state.flow).toBeNull();
		expect(declined.api.declinePendingAddition).toHaveBeenCalledTimes(1);

		const dismissed = harness();
		vi.mocked(dismissed.api.getPendingAddition).mockResolvedValue(
			filledSlot as never,
		);
		await dismissed.controller.load();
		dismissed.controller.startAddSecondDevice();
		await settle(flowIs(dismissed, "add", "confirm-fingerprint"));
		fingerprintStep(dismissed).dismiss();
		expect(dismissed.controller.state.flow).toBeNull();
		expect(dismissed.api.declinePendingAddition).toHaveBeenCalledTimes(1);
		expect(dismissed.api.declinePendingAddition).toHaveBeenCalledWith(
			"slot-1",
			"cancelled",
		);
	});

	it("gives every error step a code: the failure's, or the kit's own when the kit wrote the message", async () => {
		const h = harness();
		await h.controller.load();
		vi.mocked(h.api.openPendingAddition).mockRejectedValueOnce(
			Object.assign(new Error("failed with 503"), { code: "503", status: 503 }),
		);
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "error"));
		expect(h.controller.state.flow).toMatchObject({
			step: "error",
			code: "unavailable",
			message: "failed with 503",
		});
		h.controller.state.flow?.dismiss();

		// Stopped by the kit before any passkey prompt: the account is deployed nowhere.
		const undeployed = harness({
			chains: { 31337: { deployed: false, owners: [bytesA] } },
		});
		await undeployed.controller.load();
		undeployed.controller.startAddAddress();
		await settle(flowIs(undeployed, "address", "error"));
		expect(undeployed.controller.state.flow).toMatchObject({
			step: "error",
			code: KIT_MESSAGE_CODE,
			message: expect.stringMatching(/not deployed on any network/),
		});
	});

	it("ends every owner change with the same done fields", async () => {
		const h = harness();
		await h.controller.load();
		h.controller.startRemove(h.controller.state.owners[1]);
		await settle(flowIs(h, "remove", "confirm"));
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "remove"; step: "confirm" }
			>
		).approve();
		await settle(flowIs(h, "remove", "done"));
		expect(h.controller.state.flow).toMatchObject({
			step: "done",
			ok: true,
			chains: [{ chainId: 31337, state: "confirmed" }],
			appliedChainIds: [31337],
			endedSession: false,
		});
	});
});
