import { encodeRemoveOwnerAtIndex } from "@appliedblockchain/giano-wallet-core";
import { describe, expect, it, type vi } from "vitest";
import type { ManagementFlow } from "../../src/management/controller";
import {
	bytesA,
	bytesB,
	flowIs,
	harness,
	settle,
} from "../support/management-harness";

describe("removal (WM-27…WM-32, WK-18, WK-19)", () => {
	it("re-reads the removal index from EACH chain immediately before use (WM-29)", async () => {
		// the same owner sits at different indices on the two chains (a removal hole on B)
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA, bytesB] }, // bytesB at index 1
				31338: { deployed: true, owners: [null, bytesA, bytesB] }, // bytesB at index 2
			},
		});
		await h.controller.load();
		const target = h.controller.state.owners.find(
			(owner) => owner.ownerBytes === bytesB,
		);
		if (!target) throw new Error("no owner matches");
		h.controller.startRemove(target);
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "remove"; step: "confirm" }
			>
		).approve();
		await settle(flowIs(h, "remove", "done"));

		const sends = h.events.filter((event) => event.startsWith("send:"));
		expect(sends).toEqual([
			`send:31337:${encodeRemoveOwnerAtIndex(1, bytesB)}`,
			`send:31338:${encodeRemoveOwnerAtIndex(2, bytesB)}`,
		]);
	});

	it("refuses to open a removal flow for the last remaining owner (WM-28, WK-19)", async () => {
		const h = harness({
			chains: { 31337: { deployed: true, owners: [bytesA] } },
		});
		await h.controller.load();
		h.controller.startRemove(h.controller.state.owners[0]);
		expect(h.controller.state.flow).toBeNull();
		expect(h.controller.state.error).toMatch(/last remaining credential/);
		expect(h.controller.state.error).not.toMatch(/wallet/);
		// The kit wrote it for the user: no code.
		expect(h.controller.state.errorCode).toBeUndefined();
		expect(h.events.filter((event) => event.startsWith("send:"))).toHaveLength(
			0,
		);
	});

	it("refuses legibly on a chain where the owner is the last one, instead of submitting a revert", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA, bytesB] },
				31338: { deployed: true, owners: [bytesB] }, // last owner THERE
			},
		});
		await h.controller.load();
		const target = h.controller.state.owners.find(
			(owner) => owner.ownerBytes === bytesB,
		);
		if (!target) throw new Error("no owner matches");
		h.controller.startRemove(target);
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "remove"; step: "confirm" }
			>
		).approve();
		await settle(flowIs(h, "remove", "done"));
		const done = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "remove"; step: "done" }
		>;
		expect(done.chains.find((row) => row.chainId === 31338)).toMatchObject({
			state: "failed",
			detail: expect.stringMatching(/last owner/),
		});
		expect(
			h.events.filter((event) => event.startsWith("send:31338")),
		).toHaveLength(0);
	});

	it("marks the registry only after the chain confirmed, and ends the session when the current credential was removed (WM-30)", async () => {
		const h = harness();
		(
			h.api.markCredentialRemoved as ReturnType<typeof vi.fn>
		).mockImplementation(async () => {
			h.events.push("registry:mark-removed");
			return { ok: true, removedCurrentSession: true };
		});
		await h.controller.load();
		const target = h.controller.state.owners.find(
			(owner) => owner.credentialId === "cred-a",
		);
		if (!target) throw new Error("no owner matches");
		h.controller.startRemove(target);
		const confirm = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "remove"; step: "confirm" }
		>;
		expect(confirm.endsThisSession).toBe(true);
		confirm.approve();
		await settle(flowIs(h, "remove", "done"));

		expect(h.events.indexOf("registry:mark-removed")).toBeGreaterThan(
			h.events.indexOf("receipt:31337"),
		);
		expect(
			(
				h.controller.state.flow as Extract<
					ManagementFlow,
					{ type: "remove"; step: "done" }
				>
			).endedSession,
		).toBe(true);
		expect(h.events).toContain("logout");
		h.controller.state.flow?.dismiss();
		expect(h.controller.state.view).toBe("signed-out");
	});

	it("pre-flights each chain before its passkey prompt (WM-68)", async () => {
		const h = harness();
		await h.controller.load();
		const target = h.controller.state.owners.find(
			(owner) => owner.ownerBytes === bytesB,
		);
		if (!target) throw new Error("no owner matches");
		h.controller.startRemove(target);
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "remove"; step: "confirm" }
			>
		).approve();
		await settle(flowIs(h, "remove", "done"));
		expect(h.events.indexOf("preflight:31337")).toBeLessThan(
			h.events.indexOf(`send:31337:${encodeRemoveOwnerAtIndex(1, bytesB)}`),
		);
	});

	it("ends this device's session when removing the passkey in use, even if wallet-api cannot confirm it", async () => {
		const h = harness({
			chains: { 31337: { deployed: true, owners: [bytesA, bytesB] } },
		});
		(
			h.api.markCredentialRemoved as ReturnType<typeof vi.fn>
		).mockRejectedValueOnce(new Error("wallet-api unavailable"));
		await h.controller.load();
		const current = h.controller.state.owners.find((row) => row.isCurrent);
		if (!current) throw new Error("no current owner");
		h.controller.startRemove(current);
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "remove"; step: "confirm" }
			>
		).approve();
		await settle(flowIs(h, "remove", "done"));
		expect(
			(
				h.controller.state.flow as Extract<
					ManagementFlow,
					{ type: "remove"; step: "done" }
				>
			).endedSession,
		).toBe(true);
		expect(h.events).toContain("logout");
	});
});
