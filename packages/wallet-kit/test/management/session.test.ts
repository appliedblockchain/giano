import { SessionEndedError } from "@appliedblockchain/giano-wallet-core";
import { describe, expect, it, vi } from "vitest";
import type { ManagementFlow } from "../../src/management/controller";
import { flowIs, harness, settle } from "../support/management-harness";

describe("the session ends (G5)", () => {
	it("a session wallet-api refused moves the user to sign-in with a reason, not an error", async () => {
		const h = harness();
		h.controller.subscribe(() => undefined);
		await h.controller.load();
		expect(h.controller.state.view).toBe("set");

		h.endSession("unauthorized");
		expect(h.controller.state).toMatchObject({
			view: "signed-out",
			notice: "session-ended",
			error: null,
			walletAddress: null,
		});
	});

	it("an action refused with SessionEndedError shows the notice, never the error text", async () => {
		const h = harness();
		h.controller.subscribe(() => undefined);
		await h.controller.load();
		vi.mocked(h.api.renameCredential).mockImplementationOnce(async () => {
			h.endSession("unauthorized");
			throw new SessionEndedError();
		});
		await h.controller.rename("cred-a", "laptop");
		expect(h.controller.state).toMatchObject({
			view: "signed-out",
			notice: "session-ended",
			error: null,
		});
	});

	it("keeps a claim when an expired stored session ends: a claim needs no session", async () => {
		const h = harness();
		h.controller.subscribe(() => undefined);
		// A pairing link opened on a device whose stored session had expired.
		h.controller.startClaimOnThisDevice("AB3D9KFM");
		h.endSession("unauthorized");
		expect(h.controller.state.flow).toMatchObject({
			type: "claim",
			step: "input",
			code: "AB3D9KFM",
		});
		expect(h.controller.state.notice).toBe("session-ended");
	});

	it("keeps the code to try again after a network failure, not after a refused code", async () => {
		const h = harness({ session: null });
		h.depositPasskey.mockRejectedValueOnce(new Error("fetch failed"));
		h.controller.startClaimOnThisDevice("AB3D9KFM");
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
			code: "AB3D9KFM",
		});

		h.controller.state.flow?.dismiss();
		h.depositPasskey.mockRejectedValueOnce(
			Object.assign(new Error("expired"), { code: "pending-expired" }),
		);
		h.controller.startClaimOnThisDevice("AB3D9KFM");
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
		expect(h.controller.state.flow).toMatchObject({ step: "input", code: "" });
	});

	it("ignores an argument to startClaimOnThisDevice that is not a code", async () => {
		const h = harness({ session: null });
		h.controller.startClaimOnThisDevice({ type: "click" } as unknown as string);
		expect(h.controller.state.flow).toMatchObject({ step: "input", code: "" });
	});

	it("drops an open flow when the session ends", async () => {
		const h = harness();
		h.controller.subscribe(() => undefined);
		await h.controller.load();
		h.controller.startAddSecondDevice();
		await settle(() => h.controller.state.flow !== null);
		h.endSession("unauthorized");
		expect(h.controller.state.flow).toBeNull();
		expect(h.controller.state.view).toBe("signed-out");
	});

	it("signing out of this device or everywhere says nothing about a refused session", async () => {
		const h = harness();
		h.controller.subscribe(() => undefined);
		await h.controller.load();
		await h.controller.logout();
		expect(h.controller.state).toMatchObject({
			view: "signed-out",
			notice: null,
		});
	});

	it("sign out everywhere confirms it, or says other devices may still be signed in", async () => {
		const h = harness();
		h.controller.subscribe(() => undefined);
		await h.controller.load();
		await h.controller.logoutAll();
		expect(h.events).toContain("logout-all");
		expect(h.controller.state).toMatchObject({
			view: "signed-out",
			notice: "signed-out-everywhere",
		});

		const offline = harness();
		offline.controller.subscribe(() => undefined);
		await offline.controller.load();
		offline.failLogoutAll();
		await offline.controller.logoutAll();
		expect(offline.controller.state.notice).toBe(
			"signed-out-everywhere-unconfirmed",
		);
	});

	it("sign out everywhere with a session wallet-api had already ended says the session ended, not that it is offline", async () => {
		const h = harness();
		h.controller.subscribe(() => undefined);
		await h.controller.load();
		h.refuseLogoutAll();
		await h.controller.logoutAll();
		expect(h.controller.state).toMatchObject({
			view: "signed-out",
			notice: "session-ended",
		});
	});

	it("a sign-in clears the notice", async () => {
		const h = harness();
		h.controller.subscribe(() => undefined);
		await h.controller.load();
		h.endSession("unauthorized");
		expect(h.controller.state.notice).toBe("session-ended");
		h.issueSession();
		await h.controller.signIn();
		expect(h.controller.state.notice).toBeNull();
	});

	it("signs in with whichever passkey the device holds, never the stored user's list", async () => {
		const h = harness({ session: null });
		const runtime = h.runtimeFor(31337);
		h.issueSession();
		await h.controller.signIn();
		expect(runtime.injection.signInWithExistingPasskey).toHaveBeenCalledOnce();
		expect(
			(runtime.provider.request as ReturnType<typeof vi.fn>).mock.calls.some(
				([request]) =>
					(request as { method: string }).method === "eth_requestAccounts",
			),
		).toBe(false);
		// The controller has one name for it.
		expect("signInWithExistingPasskey" in h.controller).toBe(false);
	});

	it("destroy stops watching the session", () => {
		const h = harness();
		h.controller.subscribe(() => undefined);
		expect(h.watchers()).toBe(1);
		h.controller.destroy();
		expect(h.watchers()).toBe(0);
	});

	it("shows an error mentioning a session without signing the user out", async () => {
		const h = harness();
		(h.api.listCredentials as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
			new Error("could not reach the session store"),
		);
		await h.controller.load();
		expect(h.controller.state.view).not.toBe("signed-out");
		expect(h.controller.state.error).toMatch(/session store/);
	});

	it("keeps the user signed in when a sign-in replaced the session while the list loaded", async () => {
		const h = harness();
		(h.api.listCredentials as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
			Object.assign(new Error("sent with a session since replaced"), {
				code: "session-replaced",
				status: 401,
			}),
		);
		await h.controller.load();
		expect(h.controller.state.view).not.toBe("signed-out");
		expect(h.controller.state.error).toBeNull();
	});

	it("still signs the user out on wallet-api's refusal of the session while loading", async () => {
		const h = harness();
		(h.api.listCredentials as ReturnType<typeof vi.fn>).mockRejectedValueOnce(
			Object.assign(new Error("unauthorized"), {
				code: "401",
				status: 401,
			}),
		);
		await h.controller.load();
		expect(h.controller.state.view).toBe("signed-out");
	});

	it("signs the user out when the pre-flight meets a session that ended, with nobody watching", async () => {
		const h = harness({ preflight: { state: "session-ended" } });
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(() => h.controller.state.view === "signed-out");
		expect(h.controller.state.flow).toBeNull();
		expect(h.controller.state.notice).toBe("session-ended");
		expect(h.api.openPendingAddition).not.toHaveBeenCalled();
	});
});
