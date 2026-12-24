import { isSessionEndedError } from "@appliedblockchain/giano-wallet-core";
import type { Hex } from "viem";
import { errorInfo } from "../failure-code";
import { type FlowContext, log } from "./flow-context";
import { ownerKey, passkeyOwnerKey, sameOwner } from "./owner-key";
import type { OwnerRow } from "./types";

/** Passkeys added on-chain whose save in wallet-api failed: finding them, and saving one from the owner list. */
export function createUnsavedPasskeys(ctx: FlowContext): {
	loadUnsaved: () => Promise<void>;
	saveUnsaved: (row: OwnerRow, name?: string | null) => Promise<boolean>;
} {
	const { api, unsavedNames, load } = ctx;

	/**
	 * Asks wallet-api which on-chain passkey owners with no registry row are passkeys whose save
	 * failed. Only what the owner list offers to save: when it fails, the list still renders, and
	 * says it could not check.
	 */
	async function loadUnsaved() {
		const registered = new Set(
			ctx.credentials.map((credential) =>
				passkeyOwnerKey(credential.publicKeyX, credential.publicKeyY),
			),
		);
		const keys = new Map<string, { x: Hex; y: Hex }>();
		for (const chain of ctx.chainSets)
			for (const owner of chain.set?.owners ?? [])
				if (
					owner.kind === "passkey" &&
					owner.publicKey &&
					!registered.has(ownerKey(owner.ownerBytes))
				)
					keys.set(ownerKey(owner.ownerBytes), owner.publicKey);
		ctx.unsavedUnknown = false;
		if (keys.size === 0) {
			ctx.unsaved = [];
			return;
		}
		try {
			ctx.unsaved = await api.listUnsavedAdditions(
				[...keys.values()].slice(0, 50),
			);
		} catch (err) {
			if (isSessionEndedError(err)) throw err;
			log("unsaved passkeys could not be listed", errorInfo(err).message);
			ctx.unsaved = [];
			ctx.unsavedUnknown = true;
		}
	}

	async function saveUnsaved(
		row: OwnerRow,
		name?: string | null,
	): Promise<boolean> {
		const addition = ctx.unsaved.find(
			(candidate) =>
				passkeyOwnerKey(candidate.publicKey.x, candidate.publicKey.y) ===
				ownerKey(row.ownerBytes),
		);
		if (!ctx.me || !addition) return false;
		// The chains that list it now: wallet-api binds only what a named chain confirms.
		const chainIds = ctx.chainSets
			.filter((chain) =>
				chain.set?.owners.some((owner) =>
					sameOwner(owner.ownerBytes, row.ownerBytes),
				),
			)
			.map((chain) => chain.chainId);
		if (chainIds.length === 0) return false;
		const chosen = (
			name === undefined ? (unsavedNames.get(addition.id) ?? "") : (name ?? "")
		).trim();
		try {
			await api.completePendingAddition(addition.id, {
				chainIds,
				name: chosen || undefined,
			});
		} catch (err) {
			// Only this session binds its own slot: "already used" means an earlier attempt saved it.
			if (errorInfo(err).code !== "pending-consumed") {
				// A refused session already moved the user to sign-in with its own notice.
				if (!isSessionEndedError(err))
					log("saving an unsaved passkey failed", errorInfo(err).message);
				return false;
			}
		}
		unsavedNames.delete(addition.id);
		await load();
		return true;
	}

	return { loadUnsaved, saveUnsaved };
}
