import {
	ownerFingerprint,
	publicKeyOwnerBytes,
} from "@appliedblockchain/giano-wallet-core";
import { describe, expect, it, vi } from "vitest";
import type { ManagementFlow } from "../../src/management/controller";
import type { SponsorshipPreflight } from "../../src/runtimes";
import {
	approveSameDeviceAdd,
	bytesA,
	bytesB,
	doneFlow,
	flowIs,
	harness,
	keyB,
	settle,
} from "../support/management-harness";

describe("adding a passkey (WM-14, WM-15, WM-20)", () => {
	it("pre-flights sponsorship BEFORE any passkey ceremony; a refusal costs no prompt (WM-68, WK-13)", async () => {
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
		expect(h.controller.state.flow).toMatchObject({
			type: "refused",
			reason: "wallet-management-not-sponsored",
		});
		expect(h.depositPasskey).not.toHaveBeenCalled();
		expect(h.events.filter((event) => event.startsWith("send:"))).toHaveLength(
			0,
		);
	});

	it("goes on to the ceremony when the first chain refuses but a later one sponsors", async () => {
		const notOnThisChain: SponsorshipPreflight = {
			state: "refused",
			reason: "sponsorship-disabled",
			message: "this tenant is not registered on the paymaster",
			ruleResults: [{ rule: "paymaster-tenant", passed: false }],
		};
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA] },
				31338: { deployed: true, owners: [bytesA] },
			},
			preflights: { 31337: notOnThisChain },
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(() => h.depositPasskey.mock.calls.length > 0);
		expect(h.depositPasskey.mock.calls[0][0].userName).toBe("Test Wallet");
		expect(h.events).toContain("preflight:31338");
		expect(h.controller.state.flow?.type).not.toBe("refused");
	});

	it("refuses before the ceremony only when every chain refuses, reporting the tenant's own reason", async () => {
		const notOnThisChain: SponsorshipPreflight = {
			state: "refused",
			reason: "sponsorship-disabled",
			message: "this tenant is not registered on the paymaster",
			ruleResults: [{ rule: "paymaster-tenant", passed: false }],
		};
		const notSponsored: SponsorshipPreflight = {
			state: "refused",
			reason: "wallet-management-not-sponsored",
			message: "off",
			ruleResults: [],
		};
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA] },
				31338: { deployed: true, owners: [bytesA] },
			},
			preflights: { 31337: notOnThisChain, 31338: notSponsored },
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "refused"));
		expect(h.controller.state.flow).toMatchObject({
			type: "refused",
			reason: "wallet-management-not-sponsored",
		});
		expect(h.depositPasskey).not.toHaveBeenCalled();
	});

	it("counts no chain where the account is not deployed, since the change would not apply there (WM-46, WM-68)", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA] },
				31338: { deployed: false, owners: [] },
			},
			preflights: {
				31337: {
					state: "refused",
					reason: "sponsorship-disabled",
					message: "off on this chain",
					ruleResults: [],
				},
				31338: { state: "sponsored" },
			},
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "refused"));
		expect(h.controller.state.flow).toMatchObject({
			reason: "sponsorship-disabled",
		});
		expect(h.events).not.toContain("preflight:31338");
		expect(h.depositPasskey).not.toHaveBeenCalled();
	});

	it("ends the session when any chain says it ended, even after another chain was unavailable", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA] },
				31338: { deployed: true, owners: [bytesA] },
			},
			preflights: {
				31337: { state: "unavailable", message: "timeout" },
				31338: { state: "session-ended" },
			},
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(() => h.controller.state.view === "signed-out");
		expect(h.controller.state.notice).toBe("session-ended");
		expect(h.depositPasskey).not.toHaveBeenCalled();
	});

	it("shows a refusal over another chain that was unavailable, rather than asking for a retry", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA] },
				31338: { deployed: true, owners: [bytesA] },
			},
			preflights: {
				31337: { state: "unavailable", message: "timeout" },
				31338: {
					state: "refused",
					reason: "wallet-management-not-sponsored",
					message: "off",
					ruleResults: [],
				},
			},
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "refused"));
		expect(h.controller.state.flow).toMatchObject({
			reason: "wallet-management-not-sponsored",
		});
		expect(h.depositPasskey).not.toHaveBeenCalled();
	});

	it("writes the chain before the registry binds, and binds only the chains that confirmed (WM-15, WK-18)", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA] },
				31338: { deployed: false, owners: [] }, // skipped: not deployed (WM-46)
			},
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));

		const confirm = h.controller.state.flow as Extract<
			ManagementFlow,
			{ step: "confirm-fingerprint" }
		>;
		confirm.setName("Backup");
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ step: "confirm-fingerprint" }
			>
		).approve();
		await settle(flowIs(h, "add", "done"));

		// ordering: ceremony → send → receipt → THEN the registry bind
		const bind = h.events.indexOf("registry:bind");
		expect(bind).toBeGreaterThan(h.events.indexOf("receipt:31337"));
		expect(h.api.completePendingAddition).toHaveBeenCalledWith("slot-1", {
			chainIds: [31337],
			name: "Backup",
		});

		const done = h.controller.state.flow as Extract<
			ManagementFlow,
			{ step: "done"; type: "add" }
		>;
		expect(done.ok).toBe(true);
		expect(done.appliedChainIds).toEqual([31337]);
		expect(done.chains.map((row) => row.state)).toEqual([
			"confirmed",
			"skipped",
		]);
	});

	it("skips an undeployed chain for a passkey added as an owner, rather than failing it (WM-46)", async () => {
		// The passkey cannot restore an account on a chain where the account is not deployed, so
		// the deployment check must come before the restore.
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA], addedOwner: true },
				31338: { deployed: false, owners: [], addedOwner: true },
			},
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ step: "confirm-fingerprint" }
			>
		).approve();
		await settle(flowIs(h, "add", "done"));

		const done = h.controller.state.flow as Extract<
			ManagementFlow,
			{ step: "done"; type: "add" }
		>;
		expect(done.chains.map((row) => row.state)).toEqual([
			"confirmed",
			"skipped",
		]);
		expect(done.ok).toBe(true);
	});

	it("never binds when nothing confirmed on-chain", async () => {
		const h = harness();
		const runtime = h.runtimeFor(31337);
		(runtime.provider.request as ReturnType<typeof vi.fn>).mockRejectedValue(
			new Error("bundler down"),
		);
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ step: "confirm-fingerprint" }
			>
		).approve();
		await settle(flowIs(h, "add", "done"));
		expect(h.api.completePendingAddition).not.toHaveBeenCalled();
		expect(
			(
				h.controller.state.flow as Extract<
					ManagementFlow,
					{ step: "done"; type: "add" }
				>
			).ok,
		).toBe(false);
	});

	it("recomputes the cross-device fingerprint from the key AS RECEIVED, never from a backend claim (WM-20, WK-18)", async () => {
		const h = harness();
		// the backend's slot carries the key AND a lying fingerprint field the controller must ignore
		(h.api.getPendingAddition as ReturnType<typeof vi.fn>).mockResolvedValue({
			id: "slot-1",
			status: "filled",
			expiresAt: "2026-01-01T00:05:00Z",
			publicKey: keyB,
			fingerprint: "FAK-EEE",
		});
		await h.controller.load();
		h.controller.startAddSecondDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));
		const confirm = h.controller.state.flow as Extract<
			ManagementFlow,
			{ step: "confirm-fingerprint" }
		>;
		expect(confirm.fingerprint).toBe(
			ownerFingerprint(publicKeyOwnerBytes(keyB.x, keyB.y)),
		);
		expect(confirm.fingerprint).not.toBe("FAK-EEE");
	});

	it("shows device A which device and browser the new passkey came from (PS-1)", async () => {
		const h = harness();
		(h.api.getPendingAddition as ReturnType<typeof vi.fn>).mockResolvedValue({
			id: "slot-1",
			status: "filled",
			expiresAt: "2026-01-01T00:05:00Z",
			publicKey: keyB,
			addedFrom: { device: "iPhone", browser: "Safari" },
		});
		await h.controller.load();
		h.controller.startAddSecondDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));
		expect(
			(
				h.controller.state.flow as Extract<
					ManagementFlow,
					{ step: "confirm-fingerprint" }
				>
			).addedFrom,
		).toEqual({ device: "iPhone", browser: "Safari" });
	});

	it("reads the device a same-device passkey was created on from its slot", async () => {
		const h = harness();
		(h.api.getPendingAddition as ReturnType<typeof vi.fn>).mockResolvedValue({
			id: "slot-1",
			status: "filled",
			expiresAt: "2026-01-01T00:05:00Z",
			publicKey: keyB,
			addedFrom: { device: "Mac", browser: "Chrome" },
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));
		expect(
			(
				h.controller.state.flow as Extract<
					ManagementFlow,
					{ step: "confirm-fingerprint" }
				>
			).addedFrom,
		).toEqual({ device: "Mac", browser: "Chrome" });
	});

	it("declines a mismatch: the slot is declined, counted, and nothing is added (WM-21, WM-52)", async () => {
		const h = harness();
		(h.api.getPendingAddition as ReturnType<typeof vi.fn>).mockResolvedValue({
			id: "slot-1",
			status: "filled",
			expiresAt: "2026-01-01T00:05:00Z",
			publicKey: keyB,
		});
		await h.controller.load();
		h.controller.startAddSecondDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ step: "confirm-fingerprint" }
			>
		).decline();
		await settle(flowIs(h, "add", "declined"));
		expect(h.api.declinePendingAddition).toHaveBeenCalledWith(
			"slot-1",
			"fingerprint-mismatch",
		);
		expect(h.events.filter((event) => event.startsWith("send:"))).toHaveLength(
			0,
		);
	});

	it("cancels a second-device addition without counting it as a mismatch (QA-1)", async () => {
		const h = harness();
		(h.api.getPendingAddition as ReturnType<typeof vi.fn>).mockResolvedValue({
			id: "slot-1",
			status: "filled",
			expiresAt: "2026-01-01T00:05:00Z",
			publicKey: keyB,
		});
		await h.controller.load();
		h.controller.startAddSecondDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));
		const confirm = h.controller.state.flow as Extract<
			ManagementFlow,
			{ step: "confirm-fingerprint" }
		>;
		confirm.dismiss();
		await settle(() => h.controller.state.flow === null);
		expect(h.api.declinePendingAddition).toHaveBeenCalledWith(
			"slot-1",
			"cancelled",
		);
		expect(h.events.filter((event) => event.startsWith("send:"))).toHaveLength(
			0,
		);
	});

	it("surfaces an expired slot distinctly from a network failure (WM-23)", async () => {
		const h = harness();
		(h.api.getPendingAddition as ReturnType<typeof vi.fn>).mockResolvedValue({
			id: "slot-1",
			status: "expired",
			expiresAt: "2026-01-01T00:05:00Z",
			publicKey: null,
		});
		await h.controller.load();
		h.controller.startAddSecondDevice();
		await settle(flowIs(h, "add", "expired"));
	});

	it("fails, rather than skips, a chain that could not be read, so the change is not reported complete", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA] },
				31338: { deployed: true, owners: [bytesA] },
			},
		});
		(h.runtimeFor(31338) as { isAccountDeployed: unknown }).isAccountDeployed =
			async () => null;
		const done = await approveSameDeviceAdd(h);
		expect(done.chains.map((row) => row.state)).toEqual([
			"confirmed",
			"failed",
		]);
		expect(done.ok).toBe(false);
	});

	it("says the passkey is not saved when wallet-api fails to record it, and saves it on retry", async () => {
		const h = harness();
		(
			h.api.completePendingAddition as ReturnType<typeof vi.fn>
		).mockRejectedValueOnce(new Error("pending-expired"));
		const done = await approveSameDeviceAdd(h);
		expect(done.appliedChainIds).toEqual([31337]);
		expect(done.saveFailed).toBe(true);
		expect(done.ok).toBe(false);

		done.retrySave?.();
		await settle(
			() =>
				(h.controller.state.flow as { saveFailed?: boolean } | null)
					?.saveFailed !== true,
		);
		const retried = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "add"; step: "done" }
		>;
		expect(retried.ok).toBe(true);
		expect(h.api.completePendingAddition).toHaveBeenCalledTimes(2);
	});

	it("stops before any passkey prompt when sponsorship cannot be checked", async () => {
		const h = harness({
			preflight: { state: "unavailable", message: "503" } as never,
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "error"));
		expect(
			(h.controller.state.flow as Extract<ManagementFlow, { step: "error" }>)
				.message,
		).toMatch(/could not be checked/);
		// The raw answer ends the message, so a wallet with its own text needs the code.
		expect(h.controller.state.flow).toMatchObject({
			code: "sponsorship-unavailable",
		});
		expect(h.depositPasskey).not.toHaveBeenCalled();
		expect(h.api.openPendingAddition).not.toHaveBeenCalled();
	});

	it("stops polling and says so when the slot was declined elsewhere", async () => {
		const h = harness();
		(h.api.getPendingAddition as ReturnType<typeof vi.fn>).mockResolvedValue({
			id: "slot-1",
			status: "declined",
			expiresAt: "2026-01-01T00:05:00Z",
			publicKey: null,
		});
		await h.controller.load();
		h.controller.startAddSecondDevice();
		await settle(flowIs(h, "add", "error"));
		expect(
			(h.controller.state.flow as Extract<ManagementFlow, { step: "error" }>)
				.message,
		).toMatch(/declined/);
	});

	it("counts a retry refused as already used as saved: an earlier attempt saved the passkey", async () => {
		const h = harness();
		const complete = h.api.completePendingAddition as ReturnType<typeof vi.fn>;
		complete.mockRejectedValueOnce(new Error("the answer was lost"));
		complete.mockRejectedValueOnce(
			Object.assign(new Error("this pending addition was already used"), {
				code: "pending-consumed",
				status: 409,
			}),
		);
		const done = await approveSameDeviceAdd(h);
		expect(done.saveFailed).toBe(true);

		done.retrySave?.();
		await settle(() => doneFlow(h).saveFailed !== true);
		expect(doneFlow(h).ok).toBe(true);
	});

	it("runs one retry at a time, so a second click cannot replace the result of the first", async () => {
		const h = harness();
		const complete = h.api.completePendingAddition as ReturnType<typeof vi.fn>;
		complete.mockRejectedValueOnce(new Error("503"));
		let finish: () => void = () => undefined;
		complete.mockImplementationOnce(
			() =>
				new Promise((resolve) => {
					finish = () => resolve({ ok: true, credentialId: "cred-b" });
				}),
		);
		const done = await approveSameDeviceAdd(h);

		done.retrySave?.();
		expect(doneFlow(h).retrying).toBe(true);
		doneFlow(h).retrySave?.();
		done.retrySave?.();
		expect(complete).toHaveBeenCalledTimes(2);

		finish();
		await settle(() => doneFlow(h).saveFailed !== true);
		expect(doneFlow(h).ok).toBe(true);
		expect(complete).toHaveBeenCalledTimes(2);
	});

	it("says to sign in again, not to retry, when this device cannot load the wallet's account", async () => {
		const h = harness({
			chains: {
				31337: {
					deployed: true,
					owners: [bytesA, bytesB],
					addedOwner: true,
				},
			},
		});
		await h.controller.load();
		// The account is deployed, but this device cannot restore it.
		vi.mocked(h.runtimeFor(31337).provider.request).mockRejectedValue(
			new Error("restore failed"),
		);
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "error"));
		const message = (
			h.controller.state.flow as Extract<ManagementFlow, { step: "error" }>
		).message;
		expect(message).toMatch(/could not load your account/);
		expect(message).toMatch(/sign in again/);
		expect(message).not.toMatch(/could not be checked/);
		expect(h.runtimeFor(31337).checkSponsorship).not.toHaveBeenCalled();
	});

	it("says the wallet is not deployed, not to sign in again, when it is deployed on no served chain (WM-46)", async () => {
		const h = harness({
			chains: {
				31337: { deployed: false, owners: [] },
				31338: { deployed: false, owners: [] },
			},
		});
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "error"));
		const message = (
			h.controller.state.flow as Extract<ManagementFlow, { step: "error" }>
		).message;
		expect(message).toMatch(/not deployed on any network/);
		expect(message).not.toMatch(/sign in again/);
		expect(h.events).not.toContain("preflight:31337");
		expect(h.events).not.toContain("preflight:31338");
		expect(h.depositPasskey).not.toHaveBeenCalled();
		expect(h.api.openPendingAddition).not.toHaveBeenCalled();
	});
});
