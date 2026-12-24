import { describe, expect, it, vi } from "vitest";
import type { ManagementFlow } from "../../src/management/controller";
import { flowIs, harness, settle } from "../support/management-harness";

describe("renaming and lifecycle", () => {
	it("renames through the registry and reloads", async () => {
		const h = harness();
		await h.controller.load();
		await h.controller.rename("cred-a", "New name");
		expect(h.api.renameCredential).toHaveBeenCalledWith("cred-a", "New name");
	});

	it("a dismissed flow is not resurrected by a late continuation, and its orphaned slot is declined", async () => {
		const h = harness();
		let release!: () => void;
		(h.api.openPendingAddition as ReturnType<typeof vi.fn>).mockImplementation(
			() =>
				new Promise(
					(resolve) =>
						(release = () =>
							resolve({
								id: "slot-1",
								claimCode: "AB3D9KFM",
								expiresAt: "2026-01-01T00:05:00Z",
							})),
				),
		);
		await h.controller.load();
		h.controller.startAddThisDevice();
		// wait until the flow is actually blocked on the slot opening, then dismiss
		await vi.waitFor(() =>
			expect(h.api.openPendingAddition).toHaveBeenCalled(),
		);
		h.controller.state.flow?.dismiss();
		expect(h.controller.state.flow).toBeNull();

		release();
		await new Promise((resolve) => setTimeout(resolve, 20));
		expect(h.controller.state.flow).toBeNull();
		expect(h.depositPasskey).not.toHaveBeenCalled();
		await vi.waitFor(() =>
			expect(h.api.declinePendingAddition).toHaveBeenCalledWith(
				"slot-1",
				"cancelled",
			),
		);
	});

	it("gives device A the pairing link for the new device, on the wallet origin (PS-2)", async () => {
		const h = harness();
		await h.controller.load();
		h.controller.startAddSecondDevice();
		await settle(flowIs(h, "add", "claim-code"));
		const step = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "add"; step: "claim-code" }
		>;
		expect(step.pairingUrl).toBe(
			`${globalThis.location.origin}/#claim=${step.claimCode}`,
		);
		h.controller.state.flow?.dismiss();
	});

	it("declines an abandoned pending addition on dismiss (WM-52)", async () => {
		const h = harness();
		await h.controller.load();
		h.controller.startAddSecondDevice();
		await settle(flowIs(h, "add", "claim-code"));
		h.controller.state.flow?.dismiss();
		await vi.waitFor(() =>
			expect(h.api.declinePendingAddition).toHaveBeenCalledWith(
				"slot-1",
				"cancelled",
			),
		);
		expect(h.controller.state.flow).toBeNull();
	});

	it("reports whether a rename was saved", async () => {
		const h = harness();
		await h.controller.load();
		expect(await h.controller.rename("cred-a", "Laptop")).toBe(true);
		(h.api.renameCredential as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
			new Error("500"),
		);
		expect(await h.controller.rename("cred-a", "Phone")).toBe(false);
	});
});
