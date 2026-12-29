import {
	type OwnerSet,
	ownerFingerprint,
	publicKeyOwnerBytes,
	type RegistryCredential,
} from "@appliedblockchain/giano-wallet-core";
import { describe, expect, it } from "vitest";
import {
	computeState,
	type ManagementData,
} from "../../src/management/owner-rows";
import { credentialA, keyA, keyB, WALLET } from "../support/management-harness";

const bytesA = publicKeyOwnerBytes(keyA.x, keyA.y);
const bytesB = publicKeyOwnerBytes(keyB.x, keyB.y);

const passkeyOwner = (ownerBytes: `0x${string}`, index: number) => ({
	kind: "passkey" as const,
	index,
	ownerBytes,
	fingerprint: ownerFingerprint(ownerBytes),
});

function data(overrides: Partial<ManagementData> = {}): ManagementData {
	return {
		me: null,
		credentials: [],
		invites: [],
		invitesKnown: false,
		chainSets: [],
		signedOut: false,
		loadedOnce: false,
		loading: false,
		unsaved: [],
		unsavedUnknown: false,
		unsavedNames: new Map(),
		busy: false,
		error: null,
		errorCode: undefined,
		notice: null,
		flow: null,
		...overrides,
	};
}

describe("the state computed from what a controller holds", () => {
	it("is the signed-out view with nothing read, and carries no errorCode without one", () => {
		const state = computeState(data({ signedOut: true }));
		expect(state).toMatchObject({
			view: "signed-out",
			walletAddress: null,
			owners: [],
			strays: [],
			divergent: false,
			repair: null,
			deployed: false,
			pendingInvitesKnown: false,
		});
		expect(state).not.toHaveProperty("errorCode");
	});

	it("joins the chain's owners to the registry by owner bytes, whatever the case of the hex", () => {
		const set = {
			deployed: true,
			owners: [
				passkeyOwner(bytesA.toUpperCase().replace("0X", "0x") as never, 0),
				passkeyOwner(bytesB, 1),
			],
		} as unknown as OwnerSet;
		const removed: RegistryCredential = {
			...credentialA,
			credentialId: "cred-gone",
			publicKeyX: keyB.y,
			publicKeyY: keyB.x,
			removedAt: "2026-02-01T00:00:00Z",
		};
		const state = computeState(
			data({
				me: {
					externalUserId: "user",
					walletAddress: WALLET,
					credentialId: "cred-a",
				},
				credentials: [credentialA, removed],
				chainSets: [{ chainId: 1, chainName: "Chain 1", set }],
				loadedOnce: true,
				error: "boom",
				errorCode: "unavailable",
			}),
		);
		expect(state.view).toBe("set");
		expect(
			state.owners.map((row) => [row.credentialId, row.isCurrent]),
		).toEqual([
			["cred-a", true],
			[null, false],
		]);
		// A registry row the chain does not back is shown as not an owner, never omitted (WM-04).
		expect(state.strays.map((row) => row.credentialId)).toEqual(["cred-gone"]);
		expect(state.errorCode).toBe("unavailable");
		expect(state.referenceChainName).toBe("Chain 1");
	});

	it("carries on each row the deployed networks that do not list it, as ownerPresence joins them", () => {
		const both = {
			deployed: true,
			owners: [passkeyOwner(bytesA, 0), passkeyOwner(bytesB, 1)],
		} as unknown as OwnerSet;
		const onlyA = {
			deployed: true,
			owners: [passkeyOwner(bytesA, 0)],
		} as unknown as OwnerSet;
		const undeployed = { deployed: false, owners: [] } as unknown as OwnerSet;
		const stray: RegistryCredential = {
			...credentialA,
			credentialId: "cred-gone",
			publicKeyX: keyB.y,
			publicKeyY: keyB.x,
		};
		const state = computeState(
			data({
				credentials: [credentialA, stray],
				chainSets: [
					{ chainId: 1, chainName: "Chain 1", set: both },
					{ chainId: 2, chainName: "Chain 2", set: onlyA },
					// neither undeployed nor unreadable networks count as missing
					{ chainId: 3, chainName: "Chain 3", set: undeployed },
					{ chainId: 4, chainName: "Chain 4", set: null },
				],
				loadedOnce: true,
			}),
		);
		expect(state.owners.map((row) => row.missingOn)).toEqual([
			[],
			[{ chainId: 2, chainName: "Chain 2" }],
		]);
		for (const row of state.owners) {
			expect(row.missingOn).toEqual(
				state.ownerPresence.find(
					(owner) =>
						owner.ownerBytes.toLowerCase() === row.ownerBytes.toLowerCase(),
				)?.missingOn,
			);
		}
		// A registry row no network backs is on none of them: it has nothing to be missing from.
		expect(state.strays.map((row) => row.missingOn)).toEqual([[]]);
	});
});
