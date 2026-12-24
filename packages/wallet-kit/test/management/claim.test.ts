import { ownerFingerprint } from "@appliedblockchain/giano-wallet-core";
import { describe, expect, it, vi } from "vitest";
import {
	CLAIM_EXPIRED_GRACE_MS,
	type ManagementFlow,
} from "../../src/management/controller";
import {
	bytesB,
	flowIs,
	harness,
	settle,
	WALLET,
} from "../support/management-harness";

describe("the claim flow (WM-19, WM-23)", () => {
	it("deposits against the code with no session and surfaces the fingerprint to compare", async () => {
		const h = harness({ session: null });
		h.controller.startClaimOnThisDevice();
		const input = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "claim"; step: "input" }
		>;
		input.setCode("AB3D9KFM");
		(h.controller.state.flow as typeof input).submit();
		await settle(flowIs(h, "claim", "deposited"));
		expect(
			(
				h.controller.state.flow as Extract<
					ManagementFlow,
					{ type: "claim"; step: "deposited" }
				>
			).fingerprint,
		).toBe(ownerFingerprint(bytesB));
	});

	it("names the new passkey after the brand alone, shows the wallet it joins, and marks the device as holding a passkey", async () => {
		localStorage.removeItem("giano:passkey-on-device");
		const h = harness({ session: null });
		h.controller.startClaimOnThisDevice();
		const input = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "claim"; step: "input" }
		>;
		input.setCode("AB3D9KFM");
		(h.controller.state.flow as typeof input).submit();
		await settle(flowIs(h, "claim", "deposited"));

		const { userName } = h.depositPasskey.mock.calls[0][0];
		expect(userName).toBe("Test Wallet");
		expect(
			(
				h.controller.state.flow as Extract<
					ManagementFlow,
					{ type: "claim"; step: "deposited" }
				>
			).walletAddress,
		).toBe(WALLET);
		expect(localStorage.getItem("giano:passkey-on-device")).toBe("1");
		localStorage.removeItem("giano:passkey-on-device");
	});

	it("fills in the code a pairing link carried, and waits for the user to continue (PS-2)", () => {
		const h = harness({ session: null });
		h.controller.startClaimOnThisDevice("AB3D9KFM");
		const input = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "claim"; step: "input" }
		>;
		expect(input.step).toBe("input");
		expect(input.code).toBe("AB3D9KFM");
		// No passkey is created until the user continues.
		expect(h.depositPasskey).not.toHaveBeenCalled();
	});

	it.each([
		["pending-declined", "declined"],
		["pending-expired", "expired"],
		["pending-consumed", "approved"],
	])(
		"after the deposit, waits for the other device's decision: %s → %s (QA-1 bug 9)",
		async (code, step) => {
			localStorage.removeItem("giano:passkey-on-device");
			const h = harness({ session: null });
			const claim = h.api.claimPendingAddition as ReturnType<typeof vi.fn>;
			// Still waiting once, then the decision.
			claim
				.mockRejectedValueOnce(
					Object.assign(new Error("filled"), {
						code: "pending-already-filled",
						status: 409,
					}),
				)
				.mockRejectedValue(
					Object.assign(new Error(code), { code, status: 409 }),
				);
			h.controller.startClaimOnThisDevice("AB3D9KFM");
			(
				h.controller.state.flow as Extract<
					ManagementFlow,
					{ type: "claim"; step: "input" }
				>
			).submit();
			await settle(flowIs(h, "claim", step));
			expect(h.controller.state.flow).toMatchObject({
				type: "claim",
				step,
				walletAddress: WALLET,
			});
			expect(claim).toHaveBeenCalledWith("AB3D9KFM");
			expect(claim.mock.calls.length).toBeGreaterThanOrEqual(2);
			h.controller.destroy();
		},
	);

	it("keeps checking after the code expired, and turns to approved when the other device still binds it", async () => {
		localStorage.removeItem("giano:passkey-on-device");
		const h = harness({ session: null });
		const claim = h.api.claimPendingAddition as ReturnType<typeof vi.fn>;
		const expired = Object.assign(new Error("expired"), {
			code: "pending-expired",
			status: 409,
		});
		// The slot reads as expired, then the authorising device's late bind consumes it.
		claim
			.mockRejectedValueOnce(expired)
			.mockRejectedValueOnce(expired)
			.mockRejectedValue(
				Object.assign(new Error("consumed"), {
					code: "pending-consumed",
					status: 409,
				}),
			);
		const steps: string[] = [];
		h.controller.subscribe(() => {
			const step = (h.controller.state.flow as { step?: string } | null)?.step;
			if (step && steps.at(-1) !== step) steps.push(step);
		});
		h.controller.startClaimOnThisDevice("AB3D9KFM");
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "claim"; step: "input" }
			>
		).submit();
		await settle(flowIs(h, "claim", "approved"));
		expect(steps).toContain("expired");
		expect(steps.indexOf("expired")).toBeLessThan(steps.indexOf("approved"));
		expect(localStorage.getItem("giano:passkey-on-device")).toBe("1");
		localStorage.removeItem("giano:passkey-on-device");
		h.controller.destroy();
	});

	it("stops checking once the grace period after expiry has passed", async () => {
		const h = harness({ session: null });
		const claim = h.api.claimPendingAddition as ReturnType<typeof vi.fn>;
		claim.mockRejectedValue(
			Object.assign(new Error("expired"), {
				code: "pending-expired",
				status: 409,
			}),
		);
		const start = Date.now();
		const now = vi.spyOn(Date, "now").mockReturnValue(start);
		try {
			h.controller.startClaimOnThisDevice("AB3D9KFM");
			(
				h.controller.state.flow as Extract<
					ManagementFlow,
					{ type: "claim"; step: "input" }
				>
			).submit();
			await settle(flowIs(h, "claim", "expired"));
			// Still checking within the grace period.
			const before = claim.mock.calls.length;
			await settle(() => claim.mock.calls.length > before);
			now.mockReturnValue(start + CLAIM_EXPIRED_GRACE_MS);
			// The next answer past the deadline stops the poll (the backoff caps at 75 ms here).
			await new Promise((resolve) => setTimeout(resolve, 300));
			const after = claim.mock.calls.length;
			await new Promise((resolve) => setTimeout(resolve, 300));
			expect(claim.mock.calls.length).toBe(after);
			expect(h.controller.state.flow).toMatchObject({
				type: "claim",
				step: "expired",
			});
		} finally {
			now.mockRestore();
			h.controller.destroy();
		}
	});

	it("a dismissed claim's late answer leaves a newer claim's polling alone", async () => {
		const h = harness({ session: null });
		const claim = h.api.claimPendingAddition as ReturnType<typeof vi.fn>;
		const filled = () =>
			Object.assign(new Error("filled"), {
				code: "pending-already-filled",
				status: 409,
			});
		let answerFirst: (error: Error) => void = () => undefined;
		claim
			.mockImplementationOnce(
				() =>
					new Promise((_resolve, reject) => {
						answerFirst = reject;
					}),
			)
			.mockRejectedValue(filled());
		const submit = (code: string) => {
			h.controller.startClaimOnThisDevice(code);
			(
				h.controller.state.flow as Extract<
					ManagementFlow,
					{ type: "claim"; step: "input" }
				>
			).submit();
		};
		submit("AB3D9KFM");
		await settle(() => claim.mock.calls.length === 1);
		h.controller.state.flow?.dismiss();
		submit("ZX7Q2WPL");
		await settle(() => claim.mock.calls.some(([code]) => code === "ZX7Q2WPL"));
		// The first flow's answer arrives now: it must not stop the second flow's timer.
		answerFirst(filled());
		const before = claim.mock.calls.length;
		await settle(() => claim.mock.calls.length > before + 1);
		expect(claim.mock.calls.at(-1)?.[0]).toBe("ZX7Q2WPL");
		h.controller.destroy();
	});

	it("stops waiting when the flow is dismissed", async () => {
		const h = harness({ session: null });
		const claim = h.api.claimPendingAddition as ReturnType<typeof vi.fn>;
		claim.mockRejectedValue(
			Object.assign(new Error("filled"), {
				code: "pending-already-filled",
				status: 409,
			}),
		);
		h.controller.startClaimOnThisDevice("AB3D9KFM");
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "claim"; step: "input" }
			>
		).submit();
		await settle(() => claim.mock.calls.length > 0);
		h.controller.state.flow?.dismiss();
		const calls = claim.mock.calls.length;
		await new Promise((resolve) => setTimeout(resolve, 100));
		expect(claim.mock.calls.length).toBe(calls);
	});

	it("reports a dismissed passkey prompt as cancelled, through ox's wrapping error (QA-1 bug 8)", async () => {
		const h = harness({ session: null });
		const notAllowed = Object.assign(new Error("The operation was aborted"), {
			name: "NotAllowedError",
		});
		h.depositPasskey.mockRejectedValueOnce(
			Object.assign(new Error("Failed to create credential."), {
				name: "Registration.CreateFailedError",
				cause: notAllowed,
			}),
		);
		h.controller.startClaimOnThisDevice("AB3D9KFM");
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "claim"; step: "input" }
			>
		).submit();
		await settle(flowIs(h, "claim", "error"));
		const error = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "claim"; step: "error" }
		>;
		expect(error.code).toBe("cancelled");
		// The code is kept, to try again.
		error.retry?.();
		expect(h.controller.state.flow).toMatchObject({
			step: "input",
			code: "AB3D9KFM",
		});
	});

	it("keeps an unknown code to edit it, rather than to resubmit or retype it", async () => {
		const h = harness({ session: null });
		h.depositPasskey.mockRejectedValueOnce(
			Object.assign(new Error("unknown"), { code: "pending-unknown" }),
		);
		h.controller.startClaimOnThisDevice("AB3D9KFX");
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "claim"; step: "input" }
			>
		).submit();
		await settle(flowIs(h, "claim", "error"));
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "claim"; step: "error" }
			>
		).retry?.();
		expect(h.controller.state.flow).toMatchObject({
			step: "input",
			code: "AB3D9KFX",
		});
		expect(h.depositPasskey).toHaveBeenCalledTimes(1);
	});

	it("keys the error on the machine-readable code, distinct from a network failure", async () => {
		const h = harness({ session: null });
		h.depositPasskey.mockRejectedValue(
			Object.assign(new Error("expired"), { code: "pending-expired" }),
		);
		h.controller.startClaimOnThisDevice();
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "claim"; step: "input" }
			>
		).submit();
		await settle(flowIs(h, "claim", "error"));
		expect(h.controller.state.flow).toMatchObject({
			type: "claim",
			step: "error",
			code: "pending-expired",
		});
	});
});
