import {
	type OwnerSet,
	ownerFingerprint,
	ownerSetsDiverge,
	publicKeyOwnerBytes,
	type RegistryCredential,
	type TenantCapabilities,
	type UnsavedAddition,
} from "@appliedblockchain/giano-wallet-core";
import type { Hex } from "viem";
import { ownerKey, passkeyOwnerKey } from "./owner-key";
import { ownerPresence, repairPlan } from "./repair";
import type {
	ManagementFlow,
	ManagementNotice,
	ManagementState,
	OwnerRow,
	PendingInviteRow,
} from "./types";

/**
 * The owner rows a management controller shows: the pure join of what it read (the owner sets of
 * the served chains, the registry, the unsaved additions) into its `ManagementState`.
 */

export type Me = {
	externalUserId: string;
	walletAddress: Hex;
	credentialId: string;
	tenant?: TenantCapabilities;
};

export type ChainOwnerSet = {
	chainId: number;
	chainName: string;
	/** null = the chain could not be read — its own state, never an empty list (WM-05). */
	set: OwnerSet | null;
	error?: string;
};

/** What a controller has read and where it stands: everything its state is computed from. */
export type ManagementData = {
	me: Me | null;
	credentials: RegistryCredential[];
	invites: PendingInviteRow[];
	/** Whether the last read of the invites succeeded (see ManagementState.pendingInvitesKnown). */
	invitesKnown: boolean;
	chainSets: ChainOwnerSet[];
	signedOut: boolean;
	loadedOnce: boolean;
	loading: boolean;
	/** The keys this wallet deposited and never bound, which owner rows are matched to. */
	unsaved: UnsavedAddition[];
	unsavedUnknown: boolean;
	/** The name typed for a passkey whose save failed, by slot id, for a later save from the list. */
	readonly unsavedNames: Map<string, string>;
	busy: boolean;
	error: string | null;
	/** The code of `error`, when that is raw text. Every write to `error` sets both. */
	errorCode: string | undefined;
	notice: ManagementNotice | null;
	flow: ManagementFlow | null;
};

/** The state a controller emits, from what it holds now. */

export function computeState(data: ManagementData): ManagementState {
	const readable = data.chainSets.filter(
		(row): row is ChainOwnerSet & { set: OwnerSet } => row.set !== null,
	);
	// The set shown is the set ON THE CHAIN IT WAS READ FROM (WM-06): the first served
	// chain where the account is deployed and readable. When no readable chain has it and
	// another chain could not be read, nobody knows the set: that is "unreadable" (WM-05),
	// never an empty list. When every chain was read and none has it, the wallet is simply
	// not deployed yet.
	const deployedSet = readable.find((row) => row.set.deployed);
	const unknownSet =
		!deployedSet && data.chainSets.some((row) => row.set === null);
	const referenceSet =
		deployedSet ?? (unknownSet ? null : (readable[0] ?? null));
	const undeployed = !!referenceSet && !referenceSet.set.deployed;
	const divergent = readable.some((a) =>
		readable.some((b) => ownerSetsDiverge(a.set, b.set)),
	);

	const byOwnerBytes = new Map(
		data.credentials.map((credential) => [
			passkeyOwnerKey(credential.publicKeyX, credential.publicKeyY),
			credential,
		]),
	);
	const unsavedByOwnerBytes = new Map(
		data.unsaved.map((addition) => [
			passkeyOwnerKey(addition.publicKey.x, addition.publicKey.y),
			addition,
		]),
	);
	const presence = ownerPresence(
		data.chainSets,
		data.credentials,
		data.me?.credentialId ?? null,
	);
	// Each row carries the networks that do not list it, so a client does not join them again.
	const missingByOwnerBytes = new Map<string, OwnerRow["missingOn"]>();
	for (const owner of presence) {
		const key = ownerKey(owner.ownerBytes);
		if (!missingByOwnerBytes.has(key))
			missingByOwnerBytes.set(key, owner.missingOn);
	}
	const missingOn = (ownerBytes: Hex) =>
		missingByOwnerBytes.get(ownerKey(ownerBytes)) ?? [];
	const owners: OwnerRow[] = (referenceSet?.set.owners ?? []).map((owner) => {
		const credential = byOwnerBytes.get(ownerKey(owner.ownerBytes));
		const pending = credential
			? undefined
			: unsavedByOwnerBytes.get(ownerKey(owner.ownerBytes));
		return {
			kind: owner.kind,
			fingerprint: owner.fingerprint,
			ownerBytes: owner.ownerBytes,
			address: owner.address,
			name: credential?.name ?? null,
			credentialId: credential?.credentialId ?? null,
			// WM-10: the credential the current session is using is marked wherever shown.
			isCurrent:
				!!credential &&
				!!data.me &&
				credential.credentialId === data.me.credentialId,
			createdAt: credential?.createdAt ?? null,
			transports: credential?.transports ?? null,
			storage: credential?.storage ?? null,
			addedFrom: credential?.addedFrom ?? pending?.addedFrom ?? null,
			removedAt: credential?.removedAt ?? null,
			unsaved: !!pending,
			missingOn: missingOn(owner.ownerBytes),
			...(pending ? { name: data.unsavedNames.get(pending.id) ?? null } : {}),
		};
	});

	// WM-04: registry rows the chain does not back are shown as NOT owners, never omitted.
	const onChain = new Set(
		(referenceSet?.set.owners ?? []).map((owner) => ownerKey(owner.ownerBytes)),
	);
	const registryRows: OwnerRow[] = referenceSet
		? data.credentials
				.filter(
					(credential) =>
						!onChain.has(
							passkeyOwnerKey(credential.publicKeyX, credential.publicKeyY),
						),
				)
				.map((credential) => {
					const ownerBytes = publicKeyOwnerBytes(
						credential.publicKeyX,
						credential.publicKeyY,
					);
					return {
						kind: "passkey" as const,
						fingerprint: ownerFingerprint(ownerBytes),
						ownerBytes,
						name: credential.name,
						credentialId: credential.credentialId,
						isCurrent:
							!!data.me && credential.credentialId === data.me.credentialId,
						createdAt: credential.createdAt,
						transports: credential.transports,
						storage: credential.storage ?? null,
						addedFrom: credential.addedFrom ?? null,
						removedAt: credential.removedAt,
						unsaved: false,
						missingOn: missingOn(ownerBytes),
					};
				})
		: [];

	const view: ManagementState["view"] = data.flow
		? "flow"
		: data.signedOut
			? "signed-out"
			: data.loading && !data.loadedOnce
				? "loading"
				: data.loadedOnce &&
						data.chainSets.length > 0 &&
						(readable.length === 0 || unknownSet)
					? "unreadable" // WM-05: the set could not be read — its own state, never an empty list
					: "set";

	// A wallet deployed nowhere yet has exactly the owners in its factory salt: the passkey it
	// was made from. Its registry rows are its owners-to-be, not passkeys that own nothing.
	const shownOwners = undeployed
		? registryRows.filter((row) => !row.removedAt)
		: owners;
	const strays = undeployed ? [] : registryRows;

	return {
		view,
		walletAddress: data.me?.walletAddress ?? null,
		owners: shownOwners,
		strays,
		divergent,
		ownerPresence: presence,
		repair: divergent ? repairPlan(presence) : null,
		unsavedUnknown: data.unsavedUnknown,
		chains: data.chainSets.map((row) => ({
			chainId: row.chainId,
			chainName: row.chainName,
			deployed: row.set === null ? null : row.set.deployed,
			owners: row.set === null ? null : row.set.owners.length,
			error: row.error,
		})),
		referenceChainName: referenceSet?.chainName ?? null,
		deployed: readable.some((row) => row.set.deployed),
		busy: data.busy,
		error: data.error,
		...(data.errorCode ? { errorCode: data.errorCode } : {}),
		flow: data.flow,
		memberInvites: data.me?.tenant?.memberInvites ?? null,
		pendingInvites: data.invites,
		pendingInvitesKnown: data.invitesKnown,
		notice: data.notice,
	};
}
