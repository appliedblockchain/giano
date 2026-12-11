import {
	addressOwnerBytes,
	classifyOwnerBytes,
	publicKeyOwnerBytes,
} from "@appliedblockchain/giano-wallet-core";
import { type Hex, pad } from "viem";
import { describe, expect, it } from "vitest";
import { ownerPresence, repairPlan } from "../src/management/repair";

const bytesA = publicKeyOwnerBytes(
	pad("0x0a", { size: 32 }) as Hex,
	pad("0x1a", { size: 32 }) as Hex,
);
const bytesX = addressOwnerBytes("0x00000000000000000000000000000000000000aa");
const set = (...owners: Hex[]) => ({
	deployed: true,
	owners: owners.map((bytes, index) => classifyOwnerBytes(index, bytes)),
});

describe("repair plan (QA-1 bug 5)", () => {
	it("does not count an unreadable network as missing anything", () => {
		const presence = ownerPresence(
			[
				{ chainId: 1, chainName: "One", set: set(bytesA, bytesX) },
				{ chainId: 2, chainName: "Two", set: null },
			],
			[],
			null,
		);
		expect(presence.every((row) => row.missingOn.length === 0)).toBe(true);
		expect(repairPlan(presence).steps).toEqual([]);
	});

	it("plans an address owner by its address, and blocks nothing when the session's passkey is not listed", () => {
		const presence = ownerPresence(
			[
				{ chainId: 1, chainName: "One", set: set(bytesA, bytesX) },
				{ chainId: 2, chainName: "Two", set: set(bytesA) },
			],
			[],
			"unknown-credential",
		);
		const plan = repairPlan(presence);
		expect(plan.blockedChains).toEqual([]);
		expect(plan.steps).toHaveLength(1);
		expect(plan.steps[0].owner).toMatchObject({
			kind: "address",
			address: "0x00000000000000000000000000000000000000aa",
		});
		expect(plan.steps[0].addOn).toEqual([{ chainId: 2, chainName: "Two" }]);
	});
});
