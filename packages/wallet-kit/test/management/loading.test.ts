import { ownerFingerprint } from "@appliedblockchain/giano-wallet-core";
import { describe, expect, it } from "vitest";
import {
	bytesA,
	bytesB,
	credentialA,
	harness,
	WALLET,
} from "../support/management-harness";

describe("loading the set (WK-17, WM-01…WM-06)", () => {
	it("reads the owner set from the chain and joins the registry by owner bytes", async () => {
		const h = harness();
		await h.controller.load();
		const { state } = h.controller;
		expect(state.view).toBe("set");
		expect(state.walletAddress).toBe(WALLET);
		expect(state.owners).toHaveLength(2);
		expect(state.owners[0]).toMatchObject({
			name: "My passkey",
			credentialId: "cred-a",
			isCurrent: true,
			fingerprint: ownerFingerprint(bytesA),
		});
		// an on-chain owner the registry has no row for is still shown (WM-04, inverse case)
		expect(state.owners[1]).toMatchObject({
			name: null,
			credentialId: null,
			isCurrent: false,
		});
		expect(state.deployed).toBe(true);
	});

	it("carries where each passkey is stored onto its owner row, and null where the registry has no row (PS-1)", async () => {
		const storage = {
			provider: "Google Password Manager",
			synced: true,
			deviceType: "multiDevice" as const,
			aaguid: "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4",
		};
		const addedFrom = { device: "Mac", browser: "Chrome" };
		const h = harness({
			credentials: [{ ...credentialA, storage, addedFrom }],
		});
		await h.controller.load();
		expect(h.controller.state.owners[0].storage).toEqual(storage);
		expect(h.controller.state.owners[0].addedFrom).toEqual(addedFrom);
		expect(h.controller.state.owners[1].addedFrom).toBeNull();
		// the on-chain owner with no registry row has nothing to say about storage
		expect(h.controller.state.owners[1].storage).toBeNull();
	});

	it("leaves storage null for a registry row from a wallet-api that does not report it", async () => {
		const h = harness();
		await h.controller.load();
		expect(h.controller.state.owners[0].storage).toBeNull();
	});

	it("shows registry rows the chain does not back as strays, never omitted (WM-04)", async () => {
		const h = harness({
			chains: { 31337: { deployed: true, owners: [bytesB] } },
		});
		await h.controller.load();
		expect(h.controller.state.owners).toHaveLength(1);
		expect(h.controller.state.strays).toHaveLength(1);
		expect(h.controller.state.strays[0]).toMatchObject({
			credentialId: "cred-a",
			name: "My passkey",
		});
	});

	it("surfaces divergence between served chains as a problem (WM-06)", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA, bytesB] },
				31338: { deployed: true, owners: [bytesA] },
			},
		});
		await h.controller.load();
		expect(h.controller.state.divergent).toBe(true);
	});

	it("reports an unreadable chain as its own state, never an empty list (WM-05)", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA], unreachable: true },
			},
		});
		await h.controller.load();
		expect(h.controller.state.view).toBe("unreadable");
		expect(h.controller.state.owners).toHaveLength(0);
		expect(h.controller.state.chains[0]).toMatchObject({
			deployed: null,
			error: expect.stringContaining("unreachable"),
		});
	});

	it("is signed-out without a session token (WM-57)", async () => {
		const h = harness({ session: null });
		await h.controller.load();
		expect(h.controller.state.view).toBe("signed-out");
	});

	it("lists a wallet's own passkey as its owner while the wallet is deployed nowhere yet", async () => {
		const h = harness({
			chains: {
				31337: { deployed: false, owners: [] },
				31338: { deployed: false, owners: [] },
			},
		});
		await h.controller.load();
		expect(h.controller.state.view).toBe("set");
		expect(h.controller.state.deployed).toBe(false);
		expect(h.controller.state.owners.map((row) => row.credentialId)).toEqual([
			"cred-a",
		]);
		expect(h.controller.state.strays).toEqual([]);
	});

	it("is unreadable, not 'NOT an owner', when the chain that may hold the wallet cannot be read", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA], unreachable: true },
				31338: { deployed: false, owners: [] },
			},
		});
		await h.controller.load();
		expect(h.controller.state.view).toBe("unreadable");
		expect(h.controller.state.strays).toEqual([]);
	});
});
