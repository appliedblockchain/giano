import {
	SessionEndedError,
	type UnsavedAddition,
} from "@appliedblockchain/giano-wallet-core";
import { describe, expect, it, type vi } from "vitest";
import type { ManagementFlow, OwnerRow } from "../../src/management/controller";
import {
	bytesA,
	bytesB,
	flowIs,
	harness,
	keyA,
	keyB,
	settle,
} from "../support/management-harness";

describe("saving a passkey whose save failed, from the owner list", () => {
	const unsavedB: UnsavedAddition = {
		id: "slot-b",
		publicKey: keyB,
		addedFrom: { device: "iPhone", browser: "Safari" },
	};

	it("marks an on-chain owner the wallet holds an unsaved key for, and saves it on the chains that list it", async () => {
		const h = harness({
			chains: {
				31337: { deployed: true, owners: [bytesA, bytesB] },
				31338: { deployed: true, owners: [bytesA] },
			},
		});
		const list = h.api.listUnsavedAdditions as ReturnType<typeof vi.fn>;
		list.mockResolvedValueOnce([unsavedB]);
		await h.controller.load();
		const row = h.controller.state.owners.find(
			(owner) => owner.ownerBytes.toLowerCase() === bytesB.toLowerCase(),
		);
		expect(row).toMatchObject({
			unsaved: true,
			credentialId: null,
			addedFrom: { device: "iPhone", browser: "Safari" },
		});
		expect(
			h.controller.state.owners.find(
				(owner) => owner.ownerBytes.toLowerCase() === bytesA.toLowerCase(),
			)?.unsaved,
		).toBe(false);

		// Asked only about the on-chain passkey owner with no registry row.
		expect(list).toHaveBeenCalledWith([keyB]);

		expect(await h.controller.saveUnsaved(row as OwnerRow)).toBe(true);
		expect(h.api.completePendingAddition).toHaveBeenCalledWith("slot-b", {
			chainIds: [31337],
			name: undefined,
		});
		// Reloaded: the list is asked again.
		expect(list).toHaveBeenCalledTimes(2);
	});

	it("does not ask wallet-api when every passkey owner is registered", async () => {
		const h = harness({
			chains: { 31337: { deployed: true, owners: [bytesA] } },
		});
		await h.controller.load();
		expect(h.api.listUnsavedAdditions).not.toHaveBeenCalled();
		expect(h.controller.state.unsavedUnknown).toBe(false);
	});

	it("keeps the name typed before the save failed, and saves under it from the list", async () => {
		const h = harness();
		(
			h.api.completePendingAddition as ReturnType<typeof vi.fn>
		).mockRejectedValueOnce(new Error("503"));
		await h.controller.load();
		h.controller.startAddThisDevice();
		await settle(flowIs(h, "add", "confirm-fingerprint"));
		const confirm = h.controller.state.flow as Extract<
			ManagementFlow,
			{ step: "confirm-fingerprint" }
		>;
		confirm.setName("Work laptop");
		(h.controller.state.flow as typeof confirm).approve();
		await settle(flowIs(h, "add", "done"));
		expect(
			(
				h.controller.state.flow as Extract<
					ManagementFlow,
					{ type: "add"; step: "done" }
				>
			).saveFailed,
		).toBe(true);

		// Later: the list offers the passkey, under the name typed.
		(h.api.listUnsavedAdditions as ReturnType<typeof vi.fn>).mockResolvedValue([
			{ ...unsavedB, id: "slot-1" },
		]);
		h.controller.state.flow?.dismiss();
		await settle(() =>
			h.controller.state.owners.some((owner) => owner.unsaved),
		);
		const row = h.controller.state.owners.find((owner) => owner.unsaved);
		expect(row?.name).toBe("Work laptop");

		expect(await h.controller.saveUnsaved(row as OwnerRow)).toBe(true);
		expect(h.api.completePendingAddition).toHaveBeenLastCalledWith("slot-1", {
			chainIds: [31337],
			name: "Work laptop",
		});
	});

	it("saves under the name given in the list, or none for null", async () => {
		const h = harness();
		(h.api.listUnsavedAdditions as ReturnType<typeof vi.fn>).mockResolvedValue([
			unsavedB,
		]);
		await h.controller.load();
		const row = h.controller.state.owners.find((owner) => owner.unsaved);
		await h.controller.saveUnsaved(row as OwnerRow, " Phone ");
		expect(h.api.completePendingAddition).toHaveBeenLastCalledWith("slot-b", {
			chainIds: [31337],
			name: "Phone",
		});
		await h.controller.saveUnsaved(row as OwnerRow, null);
		expect(h.api.completePendingAddition).toHaveBeenLastCalledWith("slot-b", {
			chainIds: [31337],
			name: undefined,
		});
	});

	it("leaves no error behind when the session ended during a save", async () => {
		const h = harness();
		(h.api.listUnsavedAdditions as ReturnType<typeof vi.fn>).mockResolvedValue([
			unsavedB,
		]);
		(
			h.api.completePendingAddition as ReturnType<typeof vi.fn>
		).mockRejectedValueOnce(new SessionEndedError());
		await h.controller.load();
		const row = h.controller.state.owners.find((owner) => owner.unsaved);
		expect(await h.controller.saveUnsaved(row as OwnerRow)).toBe(false);
		expect(h.controller.state.error).toBeNull();
	});

	it("counts a save refused as already used as saved", async () => {
		const h = harness();
		(h.api.listUnsavedAdditions as ReturnType<typeof vi.fn>).mockResolvedValue([
			unsavedB,
		]);
		(
			h.api.completePendingAddition as ReturnType<typeof vi.fn>
		).mockRejectedValueOnce(
			Object.assign(new Error("already used"), { code: "pending-consumed" }),
		);
		await h.controller.load();
		const row = h.controller.state.owners.find((owner) => owner.unsaved);
		expect(await h.controller.saveUnsaved(row as OwnerRow)).toBe(true);
	});

	it("keeps offering the save when it fails", async () => {
		const h = harness();
		(h.api.listUnsavedAdditions as ReturnType<typeof vi.fn>).mockResolvedValue([
			unsavedB,
		]);
		(
			h.api.completePendingAddition as ReturnType<typeof vi.fn>
		).mockRejectedValueOnce(new Error("503"));
		await h.controller.load();
		const row = h.controller.state.owners.find((owner) => owner.unsaved);
		expect(await h.controller.saveUnsaved(row as OwnerRow)).toBe(false);
		// The row says so; no second error in the banner.
		expect(h.controller.state.error).toBeNull();
		expect(
			h.controller.state.owners.find((owner) => owner.unsaved),
		).toBeDefined();
	});

	it("still lists the owners when the unsaved passkeys cannot be read, and says it could not check", async () => {
		const h = harness();
		(
			h.api.listUnsavedAdditions as ReturnType<typeof vi.fn>
		).mockRejectedValueOnce(new Error("404"));
		await h.controller.load();
		expect(h.controller.state.view).toBe("set");
		expect(h.controller.state.error).toBeNull();
		expect(h.controller.state.unsavedUnknown).toBe(true);
		expect(h.controller.state.owners.every((owner) => !owner.unsaved)).toBe(
			true,
		);
	});

	it("marks nothing unsaved for a key the registry already holds", async () => {
		const h = harness();
		(h.api.listUnsavedAdditions as ReturnType<typeof vi.fn>).mockResolvedValue([
			{ ...unsavedB, publicKey: keyA },
		]);
		await h.controller.load();
		expect(h.controller.state.owners.every((owner) => !owner.unsaved)).toBe(
			true,
		);
	});
});
