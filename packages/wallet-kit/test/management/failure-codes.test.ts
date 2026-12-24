import { describe, expect, it, vi } from "vitest";
import { KIT_MESSAGE_CODE } from "../../src/management/controller";
import { flowIs, harness, settle } from "../support/management-harness";

describe("the code next to an error (D6)", () => {
	it("carries a code next to a raw error of the management state (D6)", async () => {
		/** What wallet-core's injection throws when wallet-api refuses a sign-in. */
		const signInError = (status: number, code?: string) =>
			Object.assign(
				new Error(
					`wallet-api /v1/webauthn/authentication/verify failed: ${code ?? status}`,
				),
				{ code, status },
			);
		const cases: [Error, string][] = [
			[signInError(403, "credential-removed"), "credential-removed"],
			[signInError(500, "internal"), "unavailable"],
			// A proxy's answer that is not JSON has no code.
			[signInError(502), "unavailable"],
			[signInError(429, "rate-limited"), "rate-limited"],
			[new TypeError("Failed to fetch"), "network"],
			[new DOMException("not allowed", "NotAllowedError"), "cancelled"],
		];
		for (const [error, code] of cases) {
			const h = harness({ session: null });
			vi.mocked(
				h.runtimeFor(31337).injection.signInWithExistingPasskey,
			).mockRejectedValueOnce(error);
			await h.controller.signIn();
			expect(h.controller.state.error).toBe(error.message);
			expect(h.controller.state.errorCode).toBe(code);
			// The next action clears both.
			await h.controller.logout();
			expect(h.controller.state.error).toBeNull();
			expect(h.controller.state.errorCode).toBeUndefined();
		}
	});

	it("carries the failure's code when opening an addition fails, and the kit's own code when the kit wrote the message (D6)", async () => {
		const h = harness();
		await h.controller.load();
		vi.mocked(h.api.openPendingAddition).mockRejectedValueOnce(
			Object.assign(new Error("/v1/wallet/pending-additions failed with 500"), {
				code: "500",
				status: 500,
			}),
		);
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "error"));
		expect(h.controller.state.flow).toMatchObject({
			message: "/v1/wallet/pending-additions failed with 500",
			code: "unavailable",
		});

		h.controller.state.flow?.dismiss();
		vi.mocked(h.api.getPendingAddition).mockResolvedValue({
			id: "slot-1",
			status: "consumed",
			expiresAt: "2026-01-01T00:05:00Z",
			publicKey: null,
		} as never);
		h.controller.startAddSecondDevice();
		await settle(flowIs(h, "add", "error"));
		expect(h.controller.state.flow).toMatchObject({
			message: expect.stringMatching(/already used/),
			code: KIT_MESSAGE_CODE,
		});
	});
});
