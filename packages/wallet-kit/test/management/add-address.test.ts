import { getAddress, pad } from "viem";
import { describe, expect, it } from "vitest";
import type { ManagementFlow } from "../../src/management/controller";
import {
	bytesA,
	bytesB,
	flowIs,
	type Harness,
	harness,
	settle,
	WALLET,
} from "../support/management-harness";

describe("adding an externally-owned account (WM-24…WM-26)", () => {
	const checksummed = "0x52908400098527886E0F7030069857D2E4169EE7";

	async function toInput(h: Harness) {
		await h.controller.load();
		h.controller.startAddAddress();
		await settle(flowIs(h, "address", "input"));
	}

	it("reaches the address input when the first chain refuses but a later one sponsors", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA, bytesB] },
				31338: { deployed: true, owners: [bytesA, bytesB] },
			},
			preflights: {
				31337: {
					state: "refused",
					reason: "sponsorship-disabled",
					message: "this tenant is not registered on the paymaster",
					ruleResults: [{ rule: "paymaster-tenant", passed: false }],
				},
			},
		});
		await toInput(h);
		expect(h.events).toContain("preflight:31338");
	});

	it("validates the address: checksum, format, and not the wallet itself (WM-25)", async () => {
		const h = harness();
		await toInput(h);
		let input = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "address"; step: "input" }
		>;
		input.setAddress("not-an-address");
		(h.controller.state.flow as typeof input).continue();
		expect((h.controller.state.flow as typeof input).error).toBe(
			"invalid-address",
		);

		input = h.controller.state.flow as typeof input;
		input.setAddress(checksummed.toLowerCase());
		(h.controller.state.flow as typeof input).continue();
		expect((h.controller.state.flow as typeof input).error).toBe(
			"not-checksummed",
		);

		input = h.controller.state.flow as typeof input;
		input.setAddress(getAddress(WALLET));
		(h.controller.state.flow as typeof input).continue();
		expect((h.controller.state.flow as typeof input).error).toBe("own-wallet");
	});

	it("gates approval on the explicit acknowledgement of what is granted (WM-26)", async () => {
		const h = harness();
		await toInput(h);
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "address"; step: "input" }
			>
		).setAddress(checksummed);
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "address"; step: "input" }
			>
		).continue();
		const confirm = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "address"; step: "confirm" }
		>;
		expect(confirm.address).toBe(checksummed);
		expect(confirm.grantNotice).toMatch(/full and equal control/);

		confirm.approve(); // not acknowledged: a no-op
		expect((h.controller.state.flow as { step: string }).step).toBe("confirm");

		confirm.acknowledge(true);
		(
			h.controller.state.flow as Extract<
				ManagementFlow,
				{ type: "address"; step: "confirm" }
			>
		).approve();
		await settle(flowIs(h, "address", "done"));
		expect(h.api.recordOwnerEvent).toHaveBeenCalledWith(
			expect.objectContaining({
				action: "owner-added",
				ownerKind: "address",
				owner: checksummed,
			}),
		);
	});

	it("refuses an address that is already an owner before any passkey prompt", async () => {
		const owner = getAddress("0x70997970c51812dc3a010c7d01b50e0d17dc79c8");
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA, pad(owner, { size: 32 })] },
			},
		});
		await h.controller.load();
		h.controller.startAddAddress();
		await settle(flowIs(h, "address", "input"));
		const input = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "address"; step: "input" }
		>;
		input.setAddress(owner);
		(h.controller.state.flow as typeof input).continue();
		expect(
			(
				h.controller.state.flow as Extract<
					ManagementFlow,
					{ type: "address"; step: "input" }
				>
			).error,
		).toBe("already-owner");
	});

	it("adds an address that is an owner on some chains only, skipping the chains that list it", async () => {
		const owner = getAddress("0x70997970c51812dc3a010c7d01b50e0d17dc79c8");
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA, pad(owner, { size: 32 })] },
				31338: { deployed: true, owners: [bytesA] },
			},
		});
		await h.controller.load();
		h.controller.startAddAddress();
		await settle(flowIs(h, "address", "input"));
		const input = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "address"; step: "input" }
		>;
		input.setAddress(owner);
		(h.controller.state.flow as typeof input).continue();
		const confirm = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "address"; step: "confirm" }
		>;
		expect(confirm.step).toBe("confirm");
		confirm.acknowledge(true);
		(h.controller.state.flow as typeof confirm).approve();
		await settle(flowIs(h, "address", "done"));

		const done = h.controller.state.flow as Extract<
			ManagementFlow,
			{ type: "address"; step: "done" }
		>;
		expect(done.chains.map((row) => row.state)).toEqual([
			"skipped",
			"confirmed",
		]);
		expect(done.appliedChainIds).toEqual([31338]);
		expect(h.events.filter((event) => event.startsWith("send:"))).toHaveLength(
			1,
		);
		expect(h.events.some((event) => event.startsWith("send:31338:"))).toBe(
			true,
		);
	});
});
