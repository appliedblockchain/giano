import {
	encodeAddOwnerPublicKey,
	ownerFingerprint,
	publicKeyOwnerBytes,
	type RegistryCredential,
} from "@appliedblockchain/giano-wallet-core";
import { type Hex, pad } from "viem";
import { describe, expect, it, type vi } from "vitest";
import type { ManagementFlow } from "../../src/management/controller";
import {
	bytesA,
	bytesB,
	credentialA,
	flowIs,
	harness,
	keyB,
	settle,
} from "../support/management-harness";

describe("repairing owners missing on some networks (QA-1 bug 5)", () => {
	const keyC = {
		x: pad("0x0c", { size: 32 }) as Hex,
		y: pad("0x1c", { size: 32 }) as Hex,
	};
	const bytesC = publicKeyOwnerBytes(keyC.x, keyC.y);
	const divergentChains = () => ({
		31337: { deployed: true, owners: [bytesA, bytesB, bytesC] },
		31338: { deployed: true, owners: [bytesA] },
		31339: { deployed: false, owners: [] },
	});

	it("lists which owners are missing on which deployed network, never on an undeployed one", async () => {
		const h = harness({ chains: divergentChains() });
		await h.controller.load();
		const { state } = h.controller;
		expect(state.divergent).toBe(true);
		const b = state.ownerPresence.find((row) => row.ownerBytes === bytesB);
		expect(b?.listedOn.map((chain) => chain.chainId)).toEqual([31337]);
		expect(b?.missingOn.map((chain) => chain.chainId)).toEqual([31338]);
		const a = state.ownerPresence.find((row) => row.ownerBytes === bytesA);
		expect(a?.missingOn).toEqual([]);
		expect(a?.isCurrent).toBe(true);
		expect(
			state.repair?.steps.map((step) => [
				step.owner.fingerprint,
				step.addOn.map((chain) => chain.chainId),
			]),
		).toEqual([
			[ownerFingerprint(bytesB), [31338]],
			[ownerFingerprint(bytesC), [31338]],
		]);
	});

	it("has no plan when the sets agree", async () => {
		const h = harness();
		await h.controller.load();
		expect(h.controller.state.repair).toBeNull();
		h.controller.startRepairOwners();
		expect(h.controller.state.flow).toBeNull();
	});

	it("adds each missing owner only where it is missing, after the user acknowledges the plan", async () => {
		const h = harness({ chains: divergentChains() });
		await h.controller.load();
		h.controller.startRepairOwners();
		await settle(flowIs(h, "repair", "confirm"));
		const confirm = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "repair"; step: "confirm" }
		>;
		expect(confirm.plan.steps).toHaveLength(2);
		expect(confirm.notice).toContain("do not add it back");
		// unacknowledged: nothing happens
		confirm.approve();
		expect(h.events.some((event) => event.startsWith("send:"))).toBe(false);
		confirm.acknowledge(true);
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "repair"; step: "confirm" }
			>
		).approve();
		await settle(flowIs(h, "repair", "done"));
		const sends = h.events.filter((event) => event.startsWith("send:"));
		expect(sends).toEqual([
			`send:31338:${encodeAddOwnerPublicKey(keyB.x, keyB.y)}`,
			`send:31338:${encodeAddOwnerPublicKey(keyC.x, keyC.y)}`,
		]);
		const done = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "repair"; step: "done" }
		>;
		expect(done.ok).toBe(true);
		expect(done.results.map((result) => result.appliedChainIds)).toEqual([
			[31338],
			[31338],
		]);
		// the undeployed network is not part of the change, so nothing is restored or sent there
		expect(
			done.results[0].chains.find((row) => row.chainId === 31339)?.detail,
		).toBe("not part of this change");
		expect(h.api.recordOwnerEvent).toHaveBeenCalledWith(
			expect.objectContaining({
				action: "owner-added",
				ownerKind: "passkey",
				owner: bytesB,
				chainIds: [31338],
			}),
		);
		// no registry bind: registry rows are not per network
		expect(h.api.completePendingAddition).not.toHaveBeenCalled();
	});

	it("never adds back a passkey the registry shows removed", async () => {
		const credentialB: RegistryCredential = {
			...credentialA,
			credentialId: "cred-b",
			name: "Old phone",
			publicKeyX: keyB.x,
			publicKeyY: keyB.y,
			removedAt: "2026-02-01T00:00:00Z",
		};
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA, bytesB] },
				31338: { deployed: true, owners: [bytesA] },
			},
			credentials: [credentialA, credentialB],
		});
		await h.controller.load();
		expect(h.controller.state.repair?.steps).toEqual([]);
		expect(
			h.controller.state.repair?.removed.map((row) => row.credentialId),
		).toEqual(["cred-b"]);
		h.controller.startRepairOwners();
		expect(h.controller.state.flow).toBeNull();
	});

	it("reads the registry again before each addition: a passkey removed while the plan was shown is not added back", async () => {
		const h = harness({ chains: divergentChains() });
		await h.controller.load();
		expect(h.controller.state.repair?.steps).toHaveLength(2);
		// Another device removes passkey B while the plan is on screen.
		(h.api.listCredentials as ReturnType<typeof vi.fn>).mockResolvedValue([
			credentialA,
			{
				...credentialA,
				credentialId: "cred-b",
				name: "Old phone",
				publicKeyX: keyB.x,
				publicKeyY: keyB.y,
				removedAt: "2026-02-01T00:00:00Z",
			},
		]);
		h.controller.startRepairOwners();
		await settle(flowIs(h, "repair", "confirm"));
		const confirm = () =>
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "repair"; step: "confirm" }
			>;
		confirm().acknowledge(true);
		confirm().approve();
		await settle(flowIs(h, "repair", "done"));
		const done = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "repair"; step: "done" }
		>;
		expect(done.ok).toBe(false);
		// The fields every done step has (B10): each owner's rows in turn, and where it applied.
		expect(done.chains).toEqual(
			done.results.flatMap((result) => result.chains),
		);
		expect(done.appliedChainIds).toEqual([]);
		expect(
			done.results[0].chains.find((row) => row.chainId === 31338),
		).toMatchObject({
			state: "failed",
			detail: expect.stringContaining("removed"),
		});
		expect(h.events.filter((event) => event.startsWith("send:"))).toEqual([]);
		expect(h.api.recordOwnerEvent).not.toHaveBeenCalled();
	});

	it("adds nothing for a passkey when the registry cannot be read again", async () => {
		const h = harness({ chains: divergentChains() });
		await h.controller.load();
		(h.api.listCredentials as ReturnType<typeof vi.fn>).mockRejectedValue(
			new Error("network"),
		);
		h.controller.startRepairOwners();
		await settle(flowIs(h, "repair", "confirm"));
		const confirm = () =>
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "repair"; step: "confirm" }
			>;
		confirm().acknowledge(true);
		confirm().approve();
		await settle(flowIs(h, "repair", "done"));
		expect(
			(
				h.controller.state.flow as Extract<
					ManagementFlow,
					{ type: "repair"; step: "done" }
				>
			).ok,
		).toBe(false);
		expect(h.events.filter((event) => event.startsWith("send:"))).toEqual([]);
	});

	it("blocks a network where the signed-in passkey is not an owner itself", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA, bytesB] },
				31338: { deployed: true, owners: [bytesB] },
			},
		});
		await h.controller.load();
		const plan = h.controller.state.repair;
		expect(plan?.blockedChains.map((chain) => chain.chainId)).toEqual([31338]);
		expect(plan?.steps).toEqual([]);
	});

	it("stops at the first owner whose addition failed; the rest are not attempted", async () => {
		const h = harness({ chains: divergentChains() });
		await h.controller.load();
		const request = h.runtimeFor(31338).provider.request as ReturnType<
			typeof vi.fn
		>;
		request.mockRejectedValueOnce(
			new Error("The passkey prompt was dismissed"),
		);
		h.controller.startRepairOwners();
		await settle(flowIs(h, "repair", "confirm"));
		const confirm = () =>
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "repair"; step: "confirm" }
			>;
		confirm().acknowledge(true);
		confirm().approve();
		await settle(flowIs(h, "repair", "done"));
		const done = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "repair"; step: "done" }
		>;
		expect(done.ok).toBe(false);
		expect(done.results.map((result) => result.attempted)).toEqual([
			true,
			false,
		]);
		expect(h.events.filter((event) => event.startsWith("send:"))).toEqual([]);
	});
});
