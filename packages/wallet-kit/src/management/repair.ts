import {
	type OnChainOwner,
	type OwnerSet,
	publicKeyOwnerBytes,
	type RegistryCredential,
} from "@appliedblockchain/giano-wallet-core";
import type { Address, Hex } from "viem";

/**
 * Owners that differ between served networks, and the plan that adds the missing ones (QA-1 bug 5).
 *
 * An owner change is skipped on a network where the account is not deployed (WM-46), and an account
 * deployed there later starts with only the owners in its factory salt. Nothing applies the skipped
 * change afterwards: the passkey or account added then can never act for the wallet on that network.
 * The repair adds such owners where they are missing. It never removes one.
 */

export type ChainRef = { chainId: number; chainName: string };

/** One owner of the wallet on any deployed network, and the deployed networks that do not list it. */
export type OwnerPresence = {
	kind: OnChainOwner["kind"];
	fingerprint: string;
	ownerBytes: Hex;
	/** Set for kind 'address'. */
	address?: Address;
	/** Set for kind 'passkey'. */
	publicKey?: { x: Hex; y: Hex };
	/** The registry name, when the registry has a row for this owner. */
	name: string | null;
	credentialId: string | null;
	/** Set when the registry says the passkey was removed: the repair never adds it back. */
	removedAt: string | null;
	/** True for the passkey the session signs with. */
	isCurrent: boolean;
	/** Deployed, readable networks that list it. */
	listedOn: ChainRef[];
	/** Deployed, readable networks that do not list it. Unreadable and undeployed ones are in neither. */
	missingOn: ChainRef[];
};

/** One owner to add, and the networks to add it on. */
export type RepairStep = { owner: OwnerPresence; addOn: ChainRef[] };

export type RepairPlan = {
	/** What the repair adds, owner by owner. Empty when nothing can be repaired from this session. */
	steps: RepairStep[];
	/**
	 * Networks where the passkey signed in is not an owner itself, so it cannot sign the addition
	 * there. Another passkey that is an owner there (such as the one the wallet was made with) can.
	 */
	blockedChains: ChainRef[];
	/** Owners missing somewhere that the registry shows removed: never added back. */
	removed: OwnerPresence[];
	/**
	 * Ethereum accounts missing somewhere: never added by the repair. The registry keeps no row for
	 * an account, so nothing tells one never added on a network from one removed there whose removal
	 * failed elsewhere, and adding it back would give it full control. The user adds it by hand if
	 * it should own the wallet there.
	 */
	addressOwners: OwnerPresence[];
};

/**
 * What the user is told before a repair. The chain cannot tell an owner that was never added to a
 * network from one that was removed there while its removal failed elsewhere, so the user confirms.
 */
export const REPAIR_NOTICE: string =
	"Each owner listed is added on the networks named, so it can act for the account there too, with " +
	"full control. Only continue if every one of them should own this account. If you removed one of " +
	"them and the removal did not reach every network, do not add it back: remove it again instead.";

type ChainSet = { chainId: number; chainName: string; set: OwnerSet | null };

/**
 * Every owner of the wallet on any deployed, readable network, in first-seen order, with where it
 * is listed and where it is missing. Owners are matched by owner bytes (WM-02).
 */
export function ownerPresence(
	chainSets: readonly ChainSet[],
	credentials: readonly RegistryCredential[],
	currentCredentialId: string | null,
): OwnerPresence[] {
	const deployed = chainSets.filter(
		(row): row is ChainSet & { set: OwnerSet } => row.set?.deployed === true,
	);
	const byBytes = new Map(
		credentials.map((credential) => [
			publicKeyOwnerBytes(
				credential.publicKeyX,
				credential.publicKeyY,
			).toLowerCase(),
			credential,
		]),
	);
	const seen = new Map<string, OnChainOwner>();
	for (const row of deployed)
		for (const owner of row.set.owners) {
			const key = owner.ownerBytes.toLowerCase();
			if (!seen.has(key)) seen.set(key, owner);
		}
	return [...seen.entries()].map(([key, owner]) => {
		const credential = byBytes.get(key);
		const lists = (row: ChainSet & { set: OwnerSet }) =>
			row.set.owners.some(
				(candidate) => candidate.ownerBytes.toLowerCase() === key,
			);
		const ref = (row: ChainSet) => ({
			chainId: row.chainId,
			chainName: row.chainName,
		});
		return {
			kind: owner.kind,
			fingerprint: owner.fingerprint,
			ownerBytes: owner.ownerBytes,
			...(owner.address ? { address: owner.address } : {}),
			...(owner.publicKey ? { publicKey: owner.publicKey } : {}),
			name: credential?.name ?? null,
			credentialId: credential?.credentialId ?? null,
			removedAt: credential?.removedAt ?? null,
			isCurrent:
				!!credential &&
				currentCredentialId !== null &&
				credential.credentialId === currentCredentialId,
			listedOn: deployed.filter(lists).map(ref),
			missingOn: deployed.filter((row) => !lists(row)).map(ref),
		};
	});
}

/**
 * The passkeys to add where they are missing. Ethereum accounts are listed apart, for the user to
 * add by hand (see `RepairPlan.addressOwners`). A network where the passkey signed in is not an owner is
 * blocked: the owner change is a self-call it would sign, and the account refuses its signature
 * there. When the session's passkey is not among the owners at all (`signer` null), nothing is
 * blocked here and each network's own check decides.
 */
export function repairPlan(presence: readonly OwnerPresence[]): RepairPlan {
	const signer = presence.find((owner) => owner.isCurrent) ?? null;
	const blockedChains = signer ? signer.missingOn : [];
	const blocked = new Set(blockedChains.map((chain) => chain.chainId));
	const removed: OwnerPresence[] = [];
	const addressOwners: OwnerPresence[] = [];
	const steps: RepairStep[] = [];
	for (const owner of presence) {
		if (owner.missingOn.length === 0) continue;
		if (owner.removedAt) {
			removed.push(owner);
			continue;
		}
		if (owner.kind === "address") {
			addressOwners.push(owner);
			continue;
		}
		const addOn = owner.missingOn.filter(
			(chain) => !blocked.has(chain.chainId),
		);
		if (addOn.length > 0) steps.push({ owner, addOn });
	}
	return { steps, blockedChains, removed, addressOwners };
}
