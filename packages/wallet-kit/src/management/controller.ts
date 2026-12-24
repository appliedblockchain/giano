import {
	ChainType,
	createWalletManagementApi,
	depositPasskeyIntoPendingAddition,
	encodeAddOwnerAddress,
	encodeAddOwnerPublicKey,
	encodeRemoveOwnerAtIndex,
	isSessionEndedError,
	type MemberInvite,
	type MemberInviteState,
	type OwnerSet,
	ownerFingerprint,
	ownerSetsDiverge,
	type PasskeyAddedFrom,
	type PasskeyStorage,
	publicKeyOwnerBytes,
	type RegistryCredential,
	readOwnerSet,
	type SponsorshipRefusalReason,
	type TenantCapabilities,
	type UnsavedAddition,
	type WalletManagementApi,
} from "@appliedblockchain/giano-wallet-core";
import { type Address, getAddress, type Hex, isAddress } from "viem";
import type { WalletConfig } from "../config";
import { failureCode, SPONSORSHIP_UNAVAILABLE } from "../failure-code";
import { inviteUrl, isInviteToken } from "../invites";
import { pairingUrl } from "../pairing";
import { isPasskeyPromptCancelled } from "../passkey-cancelled";
import {
	forgetInviteJoin,
	INVITE_JOIN_WINDOW_MS,
	inviteJoinOnDevice,
	markJoiningPasskeyOnDevice,
	markPasskeyOnDevice,
	passkeyName,
	recordInviteJoin,
} from "../passkey-on-device";
import type { SponsorshipPreflight, WalletRuntimes } from "../runtimes";
import {
	applyOwnerChange,
	type ChainProgress,
	clearAccount,
	OwnerChangeStopError,
} from "./apply-owner-change";
import {
	type ManagementPreflight,
	preflightManagementOnAnyChain,
} from "./preflight";
import {
	type OwnerPresence,
	ownerPresence,
	REPAIR_NOTICE,
	type RepairPlan,
	type RepairStep,
	repairPlan,
} from "./repair";

/**
 * The headless wallet-management controller (WK-16): drives the whole of
 * WALLET-MANAGEMENT-REQUIREMENTS §4 — viewing the owner set, naming, adding on this
 * device, adding from a second device, adding an externally-owned account, removal, and
 * the new device's claim — emitting state and accepting user actions, so the view is
 * pure rendering.
 *
 * The ordering invariants live HERE, not in any view (WK-18, D6): the owner set is read
 * from the chain and joined to the registry by owner bytes (WM-01/WM-02); the chain is
 * written before the registry binds (WM-15); the removal index is re-read per chain
 * immediately before use (WM-29); the cross-device fingerprint is recomputed from the key
 * as received (WM-20); and there is no construction that reaches `removeLastOwner` (WM-28,
 * WK-19).
 */

export type SponsorshipRefusal = Extract<
	SponsorshipPreflight,
	{ state: "refused" }
>;

export type OwnerRow = {
	kind: "passkey" | "address";
	/** Stable, human-comparable id derived from the owner bytes (WM-03). */
	fingerprint: string;
	/** The owner's canonical on-chain encoding — what owners are matched by (WM-02). */
	ownerBytes: Hex;
	/** Set for kind 'address'. */
	address?: Address;
	/** The user-set name, when the registry has a row for this owner. */
	name: string | null;
	/** The registry row's id, when there is one — what rename() takes. Null for address owners. */
	credentialId: string | null;
	/** True for the credential the current session uses (WM-10). */
	isCurrent: boolean;
	createdAt: string | null;
	transports: string[] | null;
	/** Where the passkey is stored, from its registry row (PS-1). Null without a row. */
	storage: PasskeyStorage | null;
	/** The device and browser it was added from, from its registry row (PS-1). Null without a row. */
	addedFrom: PasskeyAddedFrom | null;
	/** Present when the registry shows it removed but the chain still lists it, or vice-versa. */
	removedAt: string | null;
	/**
	 * True for an owner on-chain whose save failed: this wallet holds its deposited key but never
	 * bound it, so it cannot sign in yet. `saveUnsaved(row, name)` saves it. Its `name` is the one
	 * typed before the save failed, when this controller still knows it.
	 */
	unsaved: boolean;
};

/**
 * A member invite as the admin's wallet shows it (openspec member-invites): open, or waiting for
 * the admin's approval once the member set up a passkey.
 */
export type PendingInviteRow = {
	id: string;
	/** What the tenant's app called the member, e.g. "Maria (maria@example.com)". Display only. */
	label: string;
	status: "open" | "filled";
	createdAt: string;
	expiresAt: string;
	/** When the member's passkey arrived; null while open. */
	filledAt: string | null;
	/** The fingerprint of the member's passkey, to compare with them by another channel. */
	fingerprint: string | null;
	/** The member's public key; null while open. */
	publicKey: { x: Hex; y: Hex } | null;
	addedFrom: PasskeyAddedFrom | null;
	provider: string | null;
};

/** What the admin is told before approving a member: it is the whole of the decision. */
export const INVITE_APPROVAL_WARNING: string =
	"Approving makes this passkey an owner with full control of the account: it can sign anything and " +
	"remove other owners. You were not shown its fingerprint live, so confirm it with the member by " +
	"another channel before you approve.";

/**
 * What the admin is told instead when the tenant skips the fingerprint check (openspec
 * invite-fingerprint-option): the fingerprint is not shown, so the text does not mention one.
 */
export const INVITE_APPROVAL_WARNING_NO_FINGERPRINT: string =
	"Approving makes this passkey an owner with full control of the account: it can sign anything and " +
	"remove other owners. Approve it only if you invited this member and the details above look right.";

export type ManagementChainStatus = {
	chainId: number;
	chainName: string;
	/** null = the chain could not be read — its own state, never "not deployed" (WM-05). */
	deployed: boolean | null;
	/** Owner count on this chain; null when the chain could not be read. */
	owners: number | null;
	error?: string;
};

export type ManagementState = {
	view: "signed-out" | "loading" | "set" | "unreadable" | "flow";
	walletAddress: Hex | null;
	/** The owner set read from the reference chain, joined to the registry by owner bytes. */
	owners: OwnerRow[];
	/** Registry rows the chain does not back — shown as NOT owners, never omitted (WM-04). */
	strays: OwnerRow[];
	/** True when served chains disagree on the owner set — a problem, not a list (WM-06). */
	divergent: boolean;
	/**
	 * Every owner on any deployed, readable network, with the networks that list it and the deployed
	 * networks that do not: which owners are missing where.
	 */
	ownerPresence: OwnerPresence[];
	/**
	 * What `startRepairOwners` would add where, when the owner sets differ; null when they do not.
	 * Its `steps` can be empty: then nothing can be repaired from this session (see `blockedChains`).
	 */
	repair: RepairPlan | null;
	/**
	 * True when wallet-api could not say which owners are passkeys whose save failed: an owner with
	 * no registry row may then be one, with no Save offered. A client says so.
	 */
	unsavedUnknown: boolean;
	/** Per-chain deployment/readability, so the client can say "unreachable" vs "one credential". */
	chains: ManagementChainStatus[];
	/** The chain the rendered set was read from — named when more than one chain is served. */
	referenceChainName: string | null;
	/** True when the account has code on at least one served chain — owner changes need it. */
	deployed: boolean;
	busy: boolean;
	error: string | null;
	/**
	 * Present with an `error` that is, or contains, raw text from a service, a network or the browser:
	 * the service's own code, or the kind of failure ("cancelled", "rate-limited", "unavailable",
	 * "network"). Absent when the kit wrote the whole `error` for the user.
	 */
	errorCode?: string;
	/** What the session's tenant allows for member invites; null before load or from an older wallet-api. */
	memberInvites: TenantCapabilities["memberInvites"] | null;
	/** The admin's member invites that are open or waiting for approval, newest first. */
	pendingInvites: PendingInviteRow[];
	/**
	 * False until the invites were read, and after a read that failed: `pendingInvites` may then be
	 * empty or old, so a client must not say that no one is waiting.
	 */
	pendingInvitesKnown: boolean;
	/**
	 * Why the user is signed out, when there is something to say (G5): wallet-api ended the
	 * session, or the user signed out of every device (confirmed, or not, by wallet-api).
	 * Cleared on the next sign-in.
	 */
	notice: ManagementNotice | null;
};

export type ManagementNotice =
	| "session-ended"
	| "signed-out-everywhere"
	| "signed-out-everywhere-unconfirmed";

export type AddressInputError =
	| "invalid-address"
	| "not-checksummed"
	| "own-wallet"
	| "already-owner";

export type ManagementFlow =
	// add on this device / from a second device
	| { type: "add"; step: "preparing" }
	| {
			type: "add";
			step: "claim-code";
			claimCode: string;
			/**
			 * The link the new device opens, with the claim code in its fragment (PS-2): render it as a
			 * QR code for a phone to scan. Typing the code on the wallet origin still works.
			 */
			pairingUrl: string | null;
			expiresAt: string;
			cancel: () => void;
	  } // show on device A
	| {
			type: "add";
			step: "confirm-fingerprint"; // compare on both screens
			fingerprint: string;
			/** The device and browser the new passkey was created on, when wallet-api reports it. */
			addedFrom: PasskeyAddedFrom | null;
			name: string;
			setName: (name: string) => void;
			approve: () => void;
			/** The fingerprints differ: declined, counted and alertable (WM-52). */
			decline: () => void;
			/**
			 * Second device only: the user does not want this addition after all (not theirs, started
			 * by mistake). Declines the slot as "cancelled", which is not counted as a mismatch, and
			 * returns to the list. Absent on the same-device flow, where `decline` already cancels.
			 */
			cancel?: () => void;
	  }
	| { type: "add"; step: "applying"; chains: ChainProgress[] } // per-chain progress (WM-44)
	| {
			type: "add";
			step: "done";
			ok: boolean;
			/**
			 * The owner was added on-chain but wallet-api did not record the passkey, so the new
			 * device cannot sign in yet. `retrySave` tries again; it is absent once saved, and does
			 * nothing while a retry is running, which `retrying` reports.
			 */
			saveFailed?: boolean;
			retrySave?: () => void;
			retrying?: boolean;
			chains: ChainProgress[];
			appliedChainIds: number[];
			refusal?: SponsorshipRefusal;
	  }
	| { type: "add"; step: "declined" }
	| { type: "add"; step: "expired" }
	| {
			type: "add";
			step: "error";
			message: string;
			/** Present when `message` is, or contains, raw text from a service, a network or the browser. */
			code?: string;
	  }

	// add an externally-owned account
	| { type: "address"; step: "preparing" }
	| {
			type: "address";
			step: "input";
			value: string;
			setAddress: (value: string) => void;
			error: AddressInputError | null;
			continue: () => void;
	  }
	| {
			type: "address";
			step: "confirm";
			address: Address; // full, unabbreviated (WM-25)
			grantNotice: string; // "full and equal control" (WM-26)
			acknowledged: boolean;
			acknowledge: (value: boolean) => void;
			approve: () => void;
			back: () => void;
	  }
	| { type: "address"; step: "applying"; chains: ChainProgress[] }
	| {
			type: "address";
			step: "done";
			ok: boolean;
			chains: ChainProgress[];
			appliedChainIds: number[];
			refusal?: SponsorshipRefusal;
	  }
	| {
			type: "address";
			step: "error";
			message: string;
			/** Present when `message` is, or contains, raw text from a service, a network or the browser. */
			code?: string;
	  }

	// remove
	| {
			type: "remove";
			step: "confirm";
			owner: OwnerRow;
			endsThisSession: boolean;
			approve: () => void;
			cancel: () => void;
	  }
	| { type: "remove"; step: "applying"; chains: ChainProgress[] }
	| {
			type: "remove";
			step: "done";
			ok: boolean;
			endedSession: boolean;
			chains: ChainProgress[];
			appliedChainIds: number[];
			refusal?: SponsorshipRefusal;
	  }
	| {
			type: "remove";
			step: "error";
			message: string;
			/** Present when `message` is, or contains, raw text from a service, a network or the browser. */
			code?: string;
	  }

	// the new device claiming a code (needs no session — the code routes, WM-19)
	| {
			type: "claim";
			step: "input";
			code: string;
			setCode: (value: string) => void;
			submit: () => void;
	  }
	| { type: "claim"; step: "depositing" }
	| {
			type: "claim";
			step: "deposited";
			fingerprint: string;
			/** The wallet being joined, when wallet-api reports it. */
			walletAddress: Hex | null;
	  } // now compare on device A; the flow waits here for the other device's decision
	/** The other device approved: the owner is on-chain and this passkey can sign in. */
	| { type: "claim"; step: "approved"; walletAddress: Hex | null }
	/** The other device declined: nothing was added, and the passkey this device created belongs to no wallet. */
	| { type: "claim"; step: "declined"; walletAddress: Hex | null }
	/**
	 * The code expired. The other device may have approved just before and still add the passkey
	 * once the chain confirms (wallet-api binds an expired slot), so the flow keeps checking for
	 * `CLAIM_EXPIRED_GRACE_MS` and turns to `approved` if it does.
	 */
	| { type: "claim"; step: "expired"; walletAddress: Hex | null }
	| {
			type: "claim";
			step: "error";
			code: string;
			message: string;
			retry: () => void;
	  } // actionable, distinct from a network error

	// approving a member invite (openspec member-invites)
	| {
			type: "invite";
			step: "confirm";
			invite: PendingInviteRow;
			fingerprint: string;
			/**
			 * False when the tenant skips the fingerprint check: do not show `fingerprint`, nor ask the
			 * admin to compare it. `warning` is then INVITE_APPROVAL_WARNING_NO_FINGERPRINT.
			 */
			fingerprintCheck: boolean;
			/** INVITE_APPROVAL_WARNING, or the tenant's own wording. */
			warning: string;
			approve: () => void;
			/** Refuses the member's passkey: the invite closes and nothing is added. */
			decline: () => void;
			back: () => void;
	  }
	/** Reading the tenant's setting before the review; or, after Approve or Decline, checking before anything is signed, or declining. */
	| { type: "invite"; step: "preparing" }
	| { type: "invite"; step: "applying"; chains: ChainProgress[] }
	| {
			type: "invite";
			step: "done";
			ok: boolean;
			/** As the add flow's: one retry at a time, which `retrying` reports. */
			saveFailed?: boolean;
			retrySave?: () => void;
			retrying?: boolean;
			chains: ChainProgress[];
			appliedChainIds: number[];
			refusal?: SponsorshipRefusal;
	  }
	| { type: "invite"; step: "declined" }
	| {
			type: "invite";
			step: "error";
			message: string;
			/** Present when `message` is, or contains, raw text from a service, a network or the browser. */
			code?: string;
	  }

	// a member joining from an invite link (needs no session — the token routes)
	| { type: "join"; step: "checking" }
	| {
			type: "join";
			step: "ready";
			/** Creates the passkey; call it from a user gesture, as WebAuthn requires. */
			start: () => void;
	  }
	| { type: "join"; step: "creating" }
	| {
			type: "join";
			step: "waiting";
			/** The fingerprint of the passkey this device created; null when it was created earlier. */
			fingerprint: string | null;
			/** False when the tenant skips the fingerprint check: do not show `fingerprint`. */
			fingerprintCheck: boolean;
			label: string | null;
			walletAddress: Hex | null;
	  }
	| {
			type: "join";
			step: "approved";
			/**
			 * True when this device set up the approved passkey, so it can sign in here. False when it
			 * was set up elsewhere: the member signs in on that device.
			 */
			onThisDevice: boolean;
	  }
	| { type: "join"; step: "declined" }
	| { type: "join"; step: "expired" }
	| {
			type: "join";
			step: "error";
			code: string;
			message: string;
			/**
			 * Checks the invite again. Absent when the answer is final and a retry could only repeat
			 * it (`FINAL_JOIN_CODES`): a link that is not valid or unknown, one someone else used, an
			 * invite declined, expired or already approved, or invites turned off. A wallet can show
			 * "Try again" exactly when it is present.
			 */
			retry?: () => void;
	  }

	// a sponsorship refusal met before any passkey prompt (WM-48, WM-49, WK-13)
	| {
			type: "refused";
			reason: SponsorshipRefusalReason;
			message: string;
			/** The rules wallet-api evaluated; a failed `paymaster-tenant` narrows the copy. */
			ruleResults: SponsorshipRefusal["ruleResults"];
			back: () => void;
	  }

	// adding owners where they are missing (QA-1 bug 5): never removes one
	| { type: "repair"; step: "preparing" }
	| {
			type: "repair";
			step: "confirm";
			/** Exactly which owner is added on which network. */
			plan: RepairPlan;
			/** REPAIR_NOTICE: what is granted, and when not to go on. */
			notice: string;
			acknowledged: boolean;
			acknowledge: (value: boolean) => void;
			/** A no-op until acknowledged. */
			approve: () => void;
			back: () => void;
	  }
	| {
			type: "repair";
			step: "applying";
			/** The owner being added now, 0-based, of `total`. */
			index: number;
			total: number;
			owner: OwnerPresence;
			chains: ChainProgress[];
			/** The owners already handled. */
			results: RepairResult[];
	  }
	| {
			type: "repair";
			step: "done";
			/** True when every owner was added on every network planned for it. */
			ok: boolean;
			results: RepairResult[];
			refusal?: SponsorshipRefusal;
	  }
	| {
			type: "repair";
			step: "error";
			message: string;
			/** Present when `message` is, or contains, raw text from a service, a network or the browser. */
			code?: string;
	  };

/** One owner of a repair, as it ended. */
export type RepairResult = {
	owner: OwnerPresence;
	/** The networks planned for it. */
	addOn: RepairStep["addOn"];
	/** False when an earlier owner failed and the repair stopped before this one: nothing was signed. */
	attempted: boolean;
	ok: boolean;
	chains: ChainProgress[];
	appliedChainIds: number[];
};

export type ManagementController = {
	readonly state: ManagementState;
	readonly flow: ManagementFlow | null;
	subscribe: (listener: (state: ManagementState) => void) => () => void;
	load: () => Promise<void>;

	// ── sign-in (WM-57) ──
	/**
	 * Signs in with whichever passkey this device holds for the wallet origin (discoverable): one
	 * that made its wallet or one added to a wallet from another device alike. Every passkey the
	 * kit creates is discoverable (WK-20), so the browser can always list it.
	 */
	signIn: () => Promise<void>;
	/** @deprecated The same as {@link signIn}, which is now discoverable. Kept for existing callers. */
	signInWithExistingPasskey: () => Promise<void>;
	/**
	 * Creates a passkey and a new wallet on this device. `signIn` only signs in with a passkey the
	 * device already holds, so a user with no wallet yet needs this.
	 */
	createWallet: () => Promise<void>;
	logout: () => Promise<void>;
	/** Signs out of every device holding a session for this user (G5 R2). */
	logoutAll: () => Promise<void>;

	// ── the set ──
	/** Renames a passkey; resolves true when wallet-api saved it, false when it failed. */
	rename: (credentialId: string, name: string | null) => Promise<boolean>;
	/**
	 * Saves a passkey added on-chain whose save failed (`OwnerRow.unsaved`), on the chains that list
	 * it, under `name` (the name typed before, when omitted; none for null), then reloads. Resolves
	 * whether it was saved. It sets no `error`: the row that offered it says so.
	 */
	saveUnsaved: (row: OwnerRow, name?: string | null) => Promise<boolean>;

	// ── start a flow (each drives its own sub-state through `flow`) ──
	startAddThisDevice: () => void; // WM-14
	startAddSecondDevice: () => void; // WM-18…WM-23
	startAddAddress: () => void; // WM-24…WM-26
	startRemove: (owner: OwnerRow) => void; // WM-27…WM-32
	/**
	 * Adds the owners missing on some deployed networks there (`state.repair`), after the user
	 * confirms the exact plan. Never removes an owner. Does nothing when there is nothing to add.
	 */
	startRepairOwners: () => void;
	/**
	 * The NEW device's side of a handoff. `code` fills the claim code in, as when the device opened a
	 * pairing link (PS-2, see claimCodeFromUrl); the user still confirms before the passkey is created.
	 */
	startClaimOnThisDevice: (code?: string) => void;

	// ── member invites (openspec member-invites) ──
	/**
	 * Opens a member invite for the signed-in wallet and returns the link to send the member.
	 * Refused unless a platform admin turned member invites on for the tenant.
	 */
	createInvite: (
		label: string,
	) => Promise<{ inviteUrl: string; expiresAt: string }>;
	/**
	 * Shows a waiting invite for approval, with the warning and, unless the tenant skips the check, its
	 * fingerprint. The step is `preparing` until the tenant's current setting is read.
	 */
	startApproveInvite: (id: string) => void;
	/** Cancels an invite no one has used, or refuses one waiting; resolves true when wallet-api did. */
	cancelInvite: (id: string) => Promise<boolean>;
	/**
	 * The member's side: joins from an invite link's token (see inviteTokenFromUrl). Checks the
	 * invite, creates the passkey when the user starts, then waits for the admin's approval.
	 */
	joinFromInvite: (inviteToken: string) => void;

	/** Leaves the active flow: declines an abandoned slot, reloads when the flow changed the set. */
	dismissFlow: () => void;
	/** Stops timers and drops listeners (idempotent — a remount may subscribe again). */
	destroy: () => void;
};

export type CreateManagementControllerOptions = {
	runtimes: WalletRuntimes;
	config: Pick<WalletConfig, "walletApiUrl" | "branding">;
	/** How often the authorising device polls an open handoff slot (D8 phase 5). */
	pollIntervalMs?: number;
	/** The origin invite links point at. Defaults to this page's origin, the wallet origin. */
	walletOrigin?: string;
	/** Testing seams only — never set in production code. */
	internals?: {
		api?: WalletManagementApi;
		depositPasskey?: typeof depositPasskeyIntoPendingAddition;
	};
};

type Me = {
	externalUserId: string;
	walletAddress: Hex;
	credentialId: string;
	tenant?: TenantCapabilities;
};

function inviteRow(invite: MemberInvite): PendingInviteRow {
	return {
		id: invite.id,
		label: invite.label,
		status: invite.status === "filled" ? "filled" : "open",
		createdAt: invite.createdAt,
		expiresAt: invite.expiresAt,
		filledAt: invite.filledAt,
		fingerprint: invite.publicKey
			? ownerFingerprint(
					publicKeyOwnerBytes(invite.publicKey.x, invite.publicKey.y),
				)
			: null,
		publicKey: invite.publicKey,
		addedFrom: invite.addedFrom ?? null,
		provider: invite.provider,
	};
}

type ChainOwnerSet = {
	chainId: number;
	chainName: string;
	/** null = the chain could not be read — its own state, never an empty list (WM-05). */
	set: OwnerSet | null;
	error?: string;
};

const log = (label: string, data?: unknown) =>
	console.log(`[giano-wallet-kit:manage] ${label}`, data ?? "");

/** True for a flow that works without a session, so the end of one must not interrupt it. */
function flowNeedsNoSession(flow: ManagementFlow): boolean {
	// A new device claiming a code, and a member joining from an invite link.
	return flow.type === "claim" || flow.type === "join";
}

/** WM-26: what an added external address is granted, stated plainly. Tenants may word their own. */
const GRANT_NOTICE =
	"This external address gains full and equal control of your account — no threshold, no limit. " +
	"It can also act directly on-chain: those transactions are not covered by the policy checks or the " +
	"audit trail that apply here, and it pays its own gas for them.";

/**
 * The join error codes that are final answers about the invite: checking it again can only repeat
 * them, so their error step carries no `retry`.
 */
export const FINAL_JOIN_CODES: ReadonlySet<string> = new Set([
	"invite-invalid",
	"invite-already-used",
	"invite-unknown",
	"invites-not-enabled",
	"pending-unknown",
	"pending-declined",
	"pending-expired",
	"pending-consumed",
	"pending-already-filled",
]);

/**
 * How long a joining device keeps checking after its claim code expired, for an approval made just
 * before the deadline whose on-chain owner change confirms after it (wallet-api binds an expired
 * slot). Long enough for the owner change to confirm on every served chain.
 */
export const CLAIM_EXPIRED_GRACE_MS: number = 10 * 60_000;

export function createManagementController({
	runtimes,
	config,
	pollIntervalMs = 2000,
	walletOrigin,
	internals,
}: CreateManagementControllerOptions): ManagementController {
	const runtime = runtimes.runtimeFor(runtimes.servedChainIds[0]);
	const api =
		internals?.api ??
		createWalletManagementApi({
			apiUrl: config.walletApiUrl,
			getSessionToken: () => runtime.injection.getSessionToken(),
			onUnauthorized: (token) => runtime.injection.onUnauthorized(token),
		});
	const deposit =
		internals?.depositPasskey ?? depositPasskeyIntoPendingAddition;

	let me: Me | null = null;
	let credentials: RegistryCredential[] = [];
	let invites: PendingInviteRow[] = [];
	/** Whether the last read of the invites succeeded (see ManagementState.pendingInvitesKnown). */
	let invitesKnown = false;
	let chainSets: ChainOwnerSet[] = [];
	let signedOut = !runtime.injection.getSessionToken();
	let loadedOnce = false;
	let loading = false;
	/** The keys this wallet deposited and never bound, which owner rows are matched to. */
	let unsaved: UnsavedAddition[] = [];
	let unsavedUnknown = false;
	/** The name typed for a passkey whose save failed, by slot id, for a later save from the list. */
	const unsavedNames = new Map<string, string>();
	/** Counts loads, so only the latest one clears `loading` when it ends. */
	let loadGeneration = 0;
	let busy = false;
	let error: string | null = null;
	/** The code of `error`, when that is raw text. Every write to `error` sets both. */
	let errorCode: string | undefined;
	let notice: ManagementNotice | null = null;
	let flow: ManagementFlow | null = null;
	/** True once the active flow changed the wallet — dismissing it reloads the set. */
	let flowDirty = false;
	/** The removal ended this session — resolved into signed-out when the flow is dismissed. */
	let pendingEndedSession = false;
	/** The open pending-addition slot, declined if the flow is abandoned before it settles. */
	let activeSlot: { id: string; settled: boolean } | null = null;
	let pollTimer:
		| ReturnType<typeof setInterval>
		| ReturnType<typeof setTimeout>
		| null = null;

	const listeners = new Set<(state: ManagementState) => void>();
	let state = computeState();

	function notify() {
		state = computeState();
		listeners.forEach((listener) => {
			listener(state);
		});
	}

	function setFlow(next: ManagementFlow | null) {
		flow = next;
		notify();
	}

	/**
	 * Guards a flow's async continuations: a preflight, slot open or passkey deposit that
	 * resolves after the user dismissed the flow (or started another) must not resurrect it.
	 * Every flow start takes a new generation; dismissing bumps it.
	 */
	let flowGeneration = 0;
	function setFlowIf(generation: number, next: ManagementFlow | null) {
		if (generation === flowGeneration) setFlow(next);
	}

	function computeState(): ManagementState {
		const readable = chainSets.filter(
			(row): row is ChainOwnerSet & { set: OwnerSet } => row.set !== null,
		);
		// The set shown is the set ON THE CHAIN IT WAS READ FROM (WM-06): the first served
		// chain where the account is deployed and readable. When no readable chain has it and
		// another chain could not be read, nobody knows the set: that is "unreadable" (WM-05),
		// never an empty list. When every chain was read and none has it, the wallet is simply
		// not deployed yet.
		const deployedSet = readable.find((row) => row.set.deployed);
		const unknownSet =
			!deployedSet && chainSets.some((row) => row.set === null);
		const referenceSet =
			deployedSet ?? (unknownSet ? null : (readable[0] ?? null));
		const undeployed = !!referenceSet && !referenceSet.set.deployed;
		const divergent = readable.some((a) =>
			readable.some((b) => ownerSetsDiverge(a.set, b.set)),
		);

		const byOwnerBytes = new Map(
			credentials.map((credential) => [
				publicKeyOwnerBytes(
					credential.publicKeyX,
					credential.publicKeyY,
				).toLowerCase(),
				credential,
			]),
		);
		const unsavedByOwnerBytes = new Map(
			unsaved.map((addition) => [
				publicKeyOwnerBytes(
					addition.publicKey.x,
					addition.publicKey.y,
				).toLowerCase(),
				addition,
			]),
		);
		const owners: OwnerRow[] = (referenceSet?.set.owners ?? []).map((owner) => {
			const credential = byOwnerBytes.get(owner.ownerBytes.toLowerCase());
			const pending = credential
				? undefined
				: unsavedByOwnerBytes.get(owner.ownerBytes.toLowerCase());
			return {
				kind: owner.kind,
				fingerprint: owner.fingerprint,
				ownerBytes: owner.ownerBytes,
				address: owner.address,
				name: credential?.name ?? null,
				credentialId: credential?.credentialId ?? null,
				// WM-10: the credential the current session is using is marked wherever shown.
				isCurrent:
					!!credential && !!me && credential.credentialId === me.credentialId,
				createdAt: credential?.createdAt ?? null,
				transports: credential?.transports ?? null,
				storage: credential?.storage ?? null,
				addedFrom: credential?.addedFrom ?? pending?.addedFrom ?? null,
				removedAt: credential?.removedAt ?? null,
				unsaved: !!pending,
				...(pending ? { name: unsavedNames.get(pending.id) ?? null } : {}),
			};
		});

		// WM-04: registry rows the chain does not back are shown as NOT owners, never omitted.
		const onChain = new Set(
			(referenceSet?.set.owners ?? []).map((owner) =>
				owner.ownerBytes.toLowerCase(),
			),
		);
		const registryRows: OwnerRow[] = referenceSet
			? credentials
					.filter(
						(credential) =>
							!onChain.has(
								publicKeyOwnerBytes(
									credential.publicKeyX,
									credential.publicKeyY,
								).toLowerCase(),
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
							isCurrent: !!me && credential.credentialId === me.credentialId,
							createdAt: credential.createdAt,
							transports: credential.transports,
							storage: credential.storage ?? null,
							addedFrom: credential.addedFrom ?? null,
							removedAt: credential.removedAt,
							unsaved: false,
						};
					})
			: [];

		const view: ManagementState["view"] = flow
			? "flow"
			: signedOut
				? "signed-out"
				: loading && !loadedOnce
					? "loading"
					: loadedOnce &&
							chainSets.length > 0 &&
							(readable.length === 0 || unknownSet)
						? "unreadable" // WM-05: the set could not be read — its own state, never an empty list
						: "set";

		// A wallet deployed nowhere yet has exactly the owners in its factory salt: the passkey it
		// was made from. Its registry rows are its owners-to-be, not passkeys that own nothing.
		const shownOwners = undeployed
			? registryRows.filter((row) => !row.removedAt)
			: owners;
		const strays = undeployed ? [] : registryRows;
		const presence = ownerPresence(
			chainSets,
			credentials,
			me?.credentialId ?? null,
		);

		return {
			view,
			walletAddress: me?.walletAddress ?? null,
			owners: shownOwners,
			strays,
			divergent,
			ownerPresence: presence,
			repair: divergent ? repairPlan(presence) : null,
			unsavedUnknown,
			chains: chainSets.map((row) => ({
				chainId: row.chainId,
				chainName: row.chainName,
				deployed: row.set === null ? null : row.set.deployed,
				owners: row.set === null ? null : row.set.owners.length,
				error: row.error,
			})),
			referenceChainName: referenceSet?.chainName ?? null,
			deployed: readable.some((row) => row.set.deployed),
			busy,
			error,
			...(errorCode ? { errorCode } : {}),
			memberInvites: me?.tenant?.memberInvites ?? null,
			pendingInvites: invites,
			pendingInvitesKnown: invitesKnown,
			notice,
		};
	}

	function stopPolling() {
		if (pollTimer) {
			// One timer at a time, from setInterval or setTimeout: clearInterval clears either.
			clearInterval(pollTimer);
			pollTimer = null;
		}
	}

	function resetToSignedOut() {
		me = null;
		signedOut = true;
		credentials = [];
		invites = [];
		invitesKnown = false;
		chainSets = [];
		loadedOnce = false;
	}

	/**
	 * wallet-api refused the session (G5): whatever was on screen goes, an open flow included, and
	 * the user lands on sign-in with a reason instead of an error. Watched only while someone
	 * listens to this controller, so a destroyed controller holds no subscription.
	 */
	let unwatchSession: (() => void) | null = null;
	function watchSession() {
		if (unwatchSession) return;
		unwatchSession = runtime.injection.onSessionEnded((reason) => {
			if (reason !== "unauthorized") return;
			log("session ended by wallet-api");
			endRefusedSession();
		});
	}

	/**
	 * What follows wallet-api's refusal of the session, however it was learned: the watcher above,
	 * or a pre-flight that met it while nobody listened.
	 */
	function endRefusedSession() {
		void clearAccounts();
		// A flow that needs no session survives the end of one: a new device claiming a code
		// (opened from a pairing link on a device whose stored session had expired) keeps its
		// code, which the link no longer carries.
		const keep = flow !== null && flowNeedsNoSession(flow);
		if (!keep) {
			flowGeneration++;
			stopPolling();
			activeSlot = null;
			flow = null;
		}
		flowDirty = false;
		pendingEndedSession = false;
		resetToSignedOut();
		error = null;
		errorCode = undefined;
		notice = "session-ended";
		notify();
	}

	async function load(): Promise<void> {
		if (!runtime.injection.getSessionToken()) {
			resetToSignedOut();
			notify();
			return;
		}
		const generation = ++loadGeneration;
		let invitesRead = false;
		loading = true;
		error = null;
		errorCode = undefined;
		notify();
		try {
			const current = (await api.me()) as Me;
			me = current;
			signedOut = false;
			notice = null;
			credentials = await api.listCredentials();
			// Best effort: an invite list that fails to load must not hide the owners, nor empty the
			// list shown before.
			if (current.tenant?.memberInvites.enabled) {
				invites = await refreshedInvites();
			} else {
				invites = [];
				invitesKnown = true;
			}
			invitesRead = true;
			chainSets = await Promise.all(
				runtimes.servedChainIds.map(async (chainId): Promise<ChainOwnerSet> => {
					const chainRuntime = runtimes.runtimeFor(chainId);
					try {
						// WM-01: the owner set is read from the account contract, never the registry (WK-17).
						const set = await readOwnerSet(
							chainRuntime.publicClient,
							current.walletAddress,
						);
						return { chainId, chainName: chainRuntime.chainName, set };
					} catch (err) {
						// WM-05: "the chain could not be reached" is its own state — a user shown an
						// empty list would read it as fact.
						return {
							chainId,
							chainName: chainRuntime.chainName,
							set: null,
							error: (err as Error).message,
						};
					}
				}),
			);
			await loadUnsaved();
			loadedOnce = true;
			log(
				"owner sets loaded",
				chainSets.map((row) => ({
					chainId: row.chainId,
					deployed: row.set?.deployed,
					owners: row.set?.owners.length,
					error: row.error,
				})),
			);
			const readable = chainSets.filter(
				(row): row is ChainOwnerSet & { set: OwnerSet } => row.set !== null,
			);
			if (
				readable.some((a) =>
					readable.some((b) => ownerSetsDiverge(a.set, b.set)),
				)
			) {
				// WM-06/WM-53: a set that differs between served chains is a problem to surface,
				// not a list to render quietly. The operator-side alert is owed by MC-37 tooling;
				// this is the console record backing the user-facing half.
				console.error(
					"[giano-wallet-kit:manage] the owner set differs between served chains — needs reconciliation (MC-37)",
					readable.map((row) => ({
						chainId: row.chainId,
						owners: row.set.owners.map((owner) => owner.fingerprint),
					})),
				);
			}
		} catch (err) {
			const message = (err as Error).message;
			const status = (err as { status?: number }).status;
			const code = (err as { code?: unknown }).code;
			// Only wallet-api's refusal of the session signs the user out, not any message that
			// happens to mention a session. A sign-in that replaced the session while this load
			// was in flight is not a refusal: the new session's own load fills the view.
			if (code === "session-replaced") {
				log("load superseded by a new session", message);
			} else if (status === 401 || isSessionEndedError(err)) {
				resetToSignedOut();
			} else {
				error = message;
				errorCode = failureCode(err);
				// The invites shown are from an earlier load, unless this one got as far as reading them.
				if (!invitesRead && generation === loadGeneration) invitesKnown = false;
				log("load failed", { code: errorCode, message });
			}
		} finally {
			if (generation === loadGeneration) loading = false;
			notify();
		}
	}

	async function withBusy(action: () => Promise<void>): Promise<void> {
		await attempt(action);
	}

	/** Runs an action with the busy flag; resolves true when it succeeded. */
	async function attempt(action: () => Promise<void>): Promise<boolean> {
		busy = true;
		error = null;
		errorCode = undefined;
		notify();
		try {
			await action();
			return true;
		} catch (err) {
			// a refused session already moved the user to sign-in with its own notice
			if (!isSessionEndedError(err)) {
				error = (err as Error).message;
				errorCode = failureCode(err);
				log("action failed", { code: errorCode, message: error });
			}
			return false;
		} finally {
			busy = false;
			notify();
		}
	}

	/**
	 * Why a change must stop before any passkey prompt, beyond a refusal: sponsorship could not be
	 * checked, this device could not load the wallet's account, or the account is deployed on no
	 * served chain (WM-46). Null when the change can go on. A session that ended is not here: it
	 * signs the user out (`endRefusedSession`).
	 */
	const preflightStop = (
		preflight: ManagementPreflight,
	): { message: string; code?: string } | null =>
		preflight.state === "unavailable"
			? {
					message: `Sponsorship could not be checked right now, so nothing was sent and no passkey was used. Try again in a moment. (${preflight.message})`,
					code: SPONSORSHIP_UNAVAILABLE,
				}
			: preflight.state === "no-account"
				? {
						message:
							"This device could not load your account, so nothing was sent and no passkey was used. Sign out, sign in again, then retry.",
					}
				: preflight.state === "not-deployed"
					? {
							message:
								"Your account is not deployed on any network yet, so the change could not apply anywhere. Nothing was sent and no passkey was used. Retry once the account has been deployed on a network.",
						}
					: null;

	const refusedFlow = (refusal: SponsorshipRefusal): ManagementFlow => ({
		type: "refused",
		reason: refusal.reason,
		message: refusal.message,
		ruleResults: refusal.ruleResults,
		back: () => dismissFlow(),
	});

	// ── the add flows (WM-14, WM-18…WM-23) ──────────────────────────────────────────

	function startAdd(mode: "this-device" | "second-device") {
		if (!me || flow) return;
		const wallet = me.walletAddress;
		const generation = ++flowGeneration;
		setFlow({ type: "add", step: "preparing" });
		void (async () => {
			try {
				// Refusal BEFORE any passkey ceremony (WM-68, WK-13). Refused only when every chain
				// refuses: one chain's refusal says nothing of the others.
				const preflight = await preflightManagementOnAnyChain({
					runtimes,
					walletAddress: wallet,
				});
				if (generation !== flowGeneration) return; // the flow was dismissed while checking
				if (preflight.state === "session-ended") {
					endRefusedSession();
					return;
				}
				if (preflight.state === "refused") {
					log(`add(${mode}): sponsorship refused before consent`, preflight);
					setFlowIf(generation, refusedFlow(preflight));
					return;
				}
				// Stopped before any passkey prompt: a ceremony now could only end in every chain
				// failing (WM-68).
				const stop = preflightStop(preflight);
				if (stop) {
					log(`add(${mode}): stopped before consent`, preflight);
					setFlowIf(generation, { type: "add", step: "error", ...stop });
					return;
				}
				const slot = await api.openPendingAddition();
				if (generation !== flowGeneration) {
					// Dismissed while opening: the slot must not stay claimable. A cancel, not a
					// refused fingerprint, so it raises no WM-52 alert.
					void api
						.declinePendingAddition(slot.id, "cancelled")
						.catch(() => undefined);
					return;
				}
				activeSlot = { id: slot.id, settled: false };
				if (mode === "this-device") {
					// WM-14: the same pending-addition machinery as the cross-device flow with the
					// handoff collapsed — this device opens the slot, creates the credential and
					// deposits it itself.
					const userId = await runtime.injection.encodeUserId(
						crypto.randomUUID().replace(/-/g, ""),
						runtime.factoryAddress,
						ChainType.EVM,
					);
					const deposited = await deposit({
						api,
						claimCode: slot.claimCode,
						userId,
						// The brand alone: Giano does not store the name the application gave for its user.
						userName: passkeyName(config.branding.name),
					});
					log("add(this-device): credential created and deposited", {
						fingerprint: deposited.fingerprint,
					});
					// The device it was created on, as wallet-api recorded it at the deposit: the
					// default name. Best effort; the flow goes on without it.
					const addedFrom = await api
						.getPendingAddition(slot.id)
						.then((pending) => pending.addedFrom ?? null)
						.catch(() => null);
					toConfirmFingerprint(
						generation,
						slot.id,
						deposited.publicKey,
						deposited.fingerprint,
						mode,
						addedFrom,
					);
				} else {
					log("add(second-device): pending addition opened", {
						slotId: slot.id,
						expiresAt: slot.expiresAt,
					});
					setFlowIf(generation, {
						type: "add",
						step: "claim-code",
						claimCode: slot.claimCode,
						// This controller runs on the wallet origin, which is what the new device opens.
						// None on an opaque origin ("null"): typing the code still works.
						pairingUrl:
							globalThis.location.origin === "null"
								? null
								: pairingUrl(globalThis.location.origin, slot.claimCode),
						expiresAt: slot.expiresAt,
						cancel: () => void declineAdd(generation, slot.id, "cancelled"),
					});
					startPolling(generation, slot.id);
				}
			} catch (err) {
				setFlowIf(generation, {
					type: "add",
					step: "error",
					message: (err as Error).message,
					code: failureCode(err),
				});
				log(`add(${mode}): failed`, {
					code: failureCode(err),
					message: (err as Error).message,
				});
			}
		})();
	}

	// Poll the slot while the code is on screen (D8 phase 5): both devices are present and
	// awake at the same time by design.
	function startPolling(generation: number, slotId: string) {
		stopPolling();
		pollTimer = setInterval(() => {
			void (async () => {
				try {
					const slot = await api.getPendingAddition(slotId);
					if (generation !== flowGeneration) return stopPolling();
					if (slot.status === "filled" && slot.publicKey) {
						stopPolling();
						// WM-20: recomputed from x,y AS RECEIVED — never trusted from the backend's own claim.
						const fingerprint = ownerFingerprint(
							publicKeyOwnerBytes(slot.publicKey.x, slot.publicKey.y),
						);
						log("add(second-device): key deposited", { fingerprint });
						toConfirmFingerprint(
							generation,
							slotId,
							slot.publicKey,
							fingerprint,
							"second-device",
							slot.addedFrom ?? null,
						);
					} else if (slot.status === "expired") {
						stopPolling();
						activeSlot = null;
						setFlowIf(generation, { type: "add", step: "expired" }); // WM-23: distinct from a network failure
					} else if (slot.status === "declined" || slot.status === "consumed") {
						// Settled elsewhere (another tab, or a retry): nothing more can arrive.
						stopPolling();
						activeSlot = null;
						setFlowIf(generation, {
							type: "add",
							step: "error",
							message:
								slot.status === "declined"
									? "This pending addition was declined. Start again for a new code."
									: "This pending addition was already used. Start again for a new code.",
						});
					}
				} catch (err) {
					if ((err as { code?: string }).code === "pending-expired") {
						stopPolling();
						activeSlot = null;
						setFlowIf(generation, { type: "add", step: "expired" });
					}
				}
			})();
		}, pollIntervalMs);
	}

	function toConfirmFingerprint(
		generation: number,
		slotId: string,
		publicKey: { x: Hex; y: Hex },
		fingerprint: string,
		mode: "this-device" | "second-device",
		addedFrom: PasskeyAddedFrom | null,
	) {
		let name = "";
		const emit = () =>
			setFlowIf(generation, {
				type: "add",
				step: "confirm-fingerprint",
				fingerprint,
				addedFrom,
				name,
				setName: (value: string) => {
					name = value;
					emit();
				},
				approve: () =>
					void approveAdd(generation, slotId, publicKey, () => name),
				// WM-21/WM-52: a mismatch is declined, counted, and nothing is added. On the
				// same-device flow a decline is simply a cancel back to the list.
				decline: () =>
					void declineAdd(
						generation,
						slotId,
						mode === "second-device" ? "fingerprint-mismatch" : "cancelled",
					),
				...(mode === "second-device"
					? {
							cancel: () => void declineAdd(generation, slotId, "cancelled"),
						}
					: {}),
			});
		emit();
	}

	async function approveAdd(
		generation: number,
		slotId: string,
		publicKey: { x: Hex; y: Hex },
		nameOf: () => string,
	) {
		if (!me || generation !== flowGeneration) return;
		setFlow({ type: "add", step: "applying", chains: [] });
		const outcome = await applyOwnerChange({
			runtimes,
			walletAddress: me.walletAddress,
			label: "add-owner",
			buildData: async () => encodeAddOwnerPublicKey(publicKey.x, publicKey.y),
			onProgress: (rows) => {
				if (flow?.type === "add" && flow.step === "applying")
					setFlowIf(generation, { ...flow, chains: rows });
			},
		});
		let saved = true;
		if (outcome.appliedChainIds.length > 0) {
			flowDirty = true;
			activeSlot = { id: slotId, settled: true };
			saved = await bindAdded(slotId, outcome.appliedChainIds, nameOf);
			// Kept for a save from the owner list, should the user leave this screen unsaved.
			const typed = nameOf().trim();
			if (!saved && typed) unsavedNames.set(slotId, typed);
		}
		// One retry at a time: a second click while one runs is ignored, so a slow failure can
		// never replace the success screen of a retry that finished first.
		let retrying = false;
		const done = (saveFailed: boolean): ManagementFlow => ({
			type: "add",
			step: "done",
			// Not done until the new passkey can sign in: the registry must know it too.
			ok: outcome.ok && !saveFailed,
			chains: outcome.progress,
			appliedChainIds: outcome.appliedChainIds,
			refusal: outcome.refusal,
			...(saveFailed
				? {
						saveFailed: true,
						retrying,
						retrySave: () => {
							if (retrying) return;
							retrying = true;
							setFlowIf(generation, done(true));
							void (async () => {
								const retried = await bindAdded(
									slotId,
									outcome.appliedChainIds,
									nameOf,
								);
								retrying = false;
								setFlowIf(generation, done(!retried));
							})();
						},
					}
				: {}),
		});
		setFlowIf(generation, done(!saved));
	}

	/**
	 * Records the new passkey in wallet-api, AFTER the chain confirmed it (WM-15, WK-18), for the
	 * chains that confirmed. False when it failed: the owner is on-chain, but the new device cannot
	 * sign in until the registry knows the passkey, so the caller says so and offers a retry.
	 */
	async function bindAdded(
		slotId: string,
		chainIds: number[],
		nameOf: () => string,
	): Promise<boolean> {
		try {
			const name = nameOf().trim();
			await api.completePendingAddition(slotId, {
				chainIds,
				name: name || undefined,
			});
			return true;
		} catch (err) {
			// Only this session binds its own slot, so "already used" means an earlier attempt
			// saved it and its answer was lost on the way back.
			if ((err as { code?: unknown }).code === "pending-consumed") {
				log("add: the passkey was already saved by an earlier attempt", slotId);
				return true;
			}
			log(
				"add: saving the passkey failed after on-chain success — offering a retry",
				(err as Error).message,
			);
			return false;
		}
	}

	/**
	 * Declines the slot. "fingerprint-mismatch" is the user saying the keys differ, the alertable
	 * WM-52 event, and shows the declined screen; "cancelled" is the user leaving the flow.
	 */
	async function declineAdd(
		generation: number,
		slotId: string,
		reason: "fingerprint-mismatch" | "cancelled",
	) {
		stopPolling();
		await api.declinePendingAddition(slotId, reason).catch(() => undefined);
		activeSlot = null;
		if (reason === "fingerprint-mismatch") {
			log("add: fingerprint declined — nothing added");
			setFlowIf(generation, { type: "add", step: "declined" });
		} else {
			setFlowIf(generation, null);
		}
	}

	// ── the address flow (WM-24…WM-26) ──────────────────────────────────────────────

	function startAddAddress() {
		if (!me || flow) return;
		const wallet = me.walletAddress;
		const generation = ++flowGeneration;
		setFlow({ type: "address", step: "preparing" });
		void (async () => {
			// Refused only when every chain refuses: one chain's refusal says nothing of the others.
			const preflight = await preflightManagementOnAnyChain({
				runtimes,
				walletAddress: wallet,
			});
			if (generation !== flowGeneration) return;
			if (preflight.state === "session-ended") {
				endRefusedSession();
				return;
			}
			if (preflight.state === "refused") {
				log("add-address: sponsorship refused before consent", preflight);
				setFlowIf(generation, refusedFlow(preflight));
				return;
			}
			const stop = preflightStop(preflight);
			if (stop) {
				log("add-address: stopped before consent", preflight);
				setFlowIf(generation, {
					type: "address",
					step: "error",
					...stop,
				});
				return;
			}
			toAddressInput(generation, "", null);
		})();
	}

	function toAddressInput(
		generation: number,
		value: string,
		inputError: AddressInputError | null,
	) {
		let current = value;
		const emit = () =>
			setFlowIf(generation, {
				type: "address",
				step: "input",
				value: current,
				error: inputError,
				setAddress: (next: string) => {
					current = next;
					inputError = null;
					emit();
				},
				continue: () => {
					const candidate = current.trim();
					// WM-25: EIP-55 checksum correctness. viem's isAddress rejects a wrong mixed-case
					// checksum; an all-lowercase address carries no checksum to validate and is refused
					// so the user pastes the checksummed form their wallet displays.
					if (!isAddress(candidate)) {
						inputError = "invalid-address";
						return emit();
					}
					if (candidate !== getAddress(candidate)) {
						inputError = "not-checksummed";
						return emit();
					}
					if (
						me &&
						candidate.toLowerCase() === me.walletAddress.toLowerCase()
					) {
						inputError = "own-wallet";
						return emit();
					}
					// Refused here, not by the contract after a passkey prompt (AlreadyOwner), but only
					// when there is nothing to add: an owner on some chains only can be added again to
					// repair the others, and the chains that already list it are skipped.
					const reachable = chainSets.filter((row) => row.set?.deployed);
					if (
						reachable.length > 0 &&
						reachable.every((row) =>
							row.set?.owners.some(
								(owner) =>
									owner.kind === "address" &&
									owner.address?.toLowerCase() === candidate.toLowerCase(),
							),
						)
					) {
						inputError = "already-owner";
						return emit();
					}
					toAddressConfirm(generation, candidate, current);
				},
			});
		emit();
	}

	function toAddressConfirm(
		generation: number,
		address: Address,
		rawInput: string,
	) {
		let acknowledged = false;
		const emit = () =>
			setFlowIf(generation, {
				type: "address",
				step: "confirm",
				address,
				grantNotice: GRANT_NOTICE,
				acknowledged,
				acknowledge: (value: boolean) => {
					acknowledged = value;
					emit();
				},
				// The acknowledgement gates approval: an unacknowledged approve is a no-op, so a
				// view cannot skip the WM-26 statement by never rendering the checkbox.
				approve: () => {
					if (acknowledged) void approveAddress(generation, address);
				},
				back: () => toAddressInput(generation, rawInput, null),
			});
		emit();
	}

	async function approveAddress(generation: number, address: Address) {
		if (!me || generation !== flowGeneration) return;
		// The wallet the change is for, fixed now: the owner set read below is this wallet's, never
		// the address being added.
		const wallet = me.walletAddress;
		setFlow({ type: "address", step: "applying", chains: [] });
		const outcome = await applyOwnerChange({
			runtimes,
			walletAddress: wallet,
			label: "add-address",
			buildData: async (chainRuntime) => {
				// Read from THIS chain, now: a chain that already lists the address is skipped, so a
				// repair of the other chains does not revert with AlreadyOwner here.
				const set = await readOwnerSet(chainRuntime.publicClient, wallet);
				const listed = set.owners.some(
					(owner) =>
						owner.kind === "address" &&
						owner.address?.toLowerCase() === address.toLowerCase(),
				);
				return listed ? null : encodeAddOwnerAddress(address);
			},
			onProgress: (rows) => {
				if (flow?.type === "address" && flow.step === "applying")
					setFlowIf(generation, { ...flow, chains: rows });
			},
		});
		if (outcome.appliedChainIds.length > 0) {
			flowDirty = true;
			// The registry has no row for an address owner; the audit trail still records the
			// change and who authorised it (WM-50).
			await api
				.recordOwnerEvent({
					action: "owner-added",
					ownerKind: "address",
					owner: address,
					chainIds: outcome.appliedChainIds,
				})
				.catch((err) =>
					log("add-address: audit write failed", (err as Error).message),
				);
		}
		setFlowIf(generation, {
			type: "address",
			step: "done",
			ok: outcome.ok,
			chains: outcome.progress,
			appliedChainIds: outcome.appliedChainIds,
			refusal: outcome.refusal,
		});
	}

	// ── repair: add owners where they are missing (QA-1 bug 5) ──────────────────────

	function startRepairOwners() {
		if (!me || flow) return;
		const plan = state.repair;
		if (!plan || plan.steps.length === 0) return;
		const wallet = me.walletAddress;
		const generation = ++flowGeneration;
		setFlow({ type: "repair", step: "preparing" });
		void (async () => {
			// The same pre-flight as every owner change, before any passkey prompt (WM-68).
			const preflight = await preflightManagementOnAnyChain({
				runtimes,
				walletAddress: wallet,
			});
			if (generation !== flowGeneration) return;
			if (preflight.state === "session-ended") {
				endRefusedSession();
				return;
			}
			if (preflight.state === "refused") {
				log("repair: sponsorship refused before consent", preflight);
				setFlowIf(generation, refusedFlow(preflight));
				return;
			}
			const stop = preflightStop(preflight);
			if (stop) {
				log("repair: stopped before consent", preflight);
				setFlowIf(generation, { type: "repair", step: "error", ...stop });
				return;
			}
			toRepairConfirm(generation, plan);
		})();
	}

	function toRepairConfirm(generation: number, plan: RepairPlan) {
		let acknowledged = false;
		const emit = () =>
			setFlowIf(generation, {
				type: "repair",
				step: "confirm",
				plan,
				notice: REPAIR_NOTICE,
				acknowledged,
				acknowledge: (value: boolean) => {
					acknowledged = value;
					emit();
				},
				// Gated like the address flow's: a view cannot skip the notice by not rendering it.
				approve: () => {
					if (!acknowledged) return;
					if (flow?.type !== "repair" || flow.step !== "confirm") return;
					void approveRepair(generation, plan);
				},
				back: () => {
					if (generation === flowGeneration) dismissFlow();
				},
			});
		emit();
	}

	/**
	 * Throws when the registry now shows the passkey with these owner bytes as removed, or cannot
	 * be read. The repair calls it right before each addition; the error fails that network.
	 */
	async function assertPasskeyNotRemoved(ownerBytes: Hex) {
		let rows: RegistryCredential[];
		try {
			rows = await api.listCredentials();
		} catch {
			throw new OwnerChangeStopError(
				"the account's list of passkeys could not be checked, so this passkey was not added",
			);
		}
		const wanted = ownerBytes.toLowerCase();
		const row = rows.find(
			(credential) =>
				publicKeyOwnerBytes(
					credential.publicKeyX,
					credential.publicKeyY,
				).toLowerCase() === wanted,
		);
		if (row?.removedAt)
			throw new OwnerChangeStopError(
				"this passkey was removed from the account after the plan was shown, so it is not added back",
			);
	}

	async function approveRepair(generation: number, plan: RepairPlan) {
		if (!me || generation !== flowGeneration) return;
		const wallet = me.walletAddress;
		const results: RepairResult[] = [];
		let refusal: SponsorshipRefusal | undefined;
		let stopped = false;
		for (const [index, step] of plan.steps.entries()) {
			if (generation !== flowGeneration) return;
			if (stopped) {
				results.push({
					owner: step.owner,
					addOn: step.addOn,
					attempted: false,
					ok: false,
					chains: [],
					appliedChainIds: [],
				});
				continue;
			}
			const planned = new Set(step.addOn.map((chain) => chain.chainId));
			setFlow({
				type: "repair",
				step: "applying",
				index,
				total: plan.steps.length,
				owner: step.owner,
				chains: [],
				results: [...results],
			});
			const outcome = await applyOwnerChange({
				runtimes,
				walletAddress: wallet,
				label: "repair-owner",
				chainIds: [...planned],
				buildData: async (chainRuntime) => {
					// Only the networks the user confirmed, and only where the owner is still missing,
					// read from THIS chain now: a network that lists it since is skipped (AlreadyOwner).
					if (!planned.has(chainRuntime.chainId)) return null;
					const set = await readOwnerSet(chainRuntime.publicClient, wallet);
					const listed = set.owners.some(
						(owner) =>
							owner.ownerBytes.toLowerCase() ===
							step.owner.ownerBytes.toLowerCase(),
					);
					if (listed) return null;
					// The plan's registry state is from the last load. Another device may have removed
					// this passkey while the plan was on screen, so the registry is read again right
					// before signing: a removed passkey is never added back, and a registry that
					// cannot be read adds nothing.
					if (step.owner.kind === "passkey")
						await assertPasskeyNotRemoved(step.owner.ownerBytes);
					if (step.owner.kind === "passkey" && step.owner.publicKey)
						return encodeAddOwnerPublicKey(
							step.owner.publicKey.x,
							step.owner.publicKey.y,
						);
					if (step.owner.kind === "address" && step.owner.address)
						return encodeAddOwnerAddress(step.owner.address);
					throw new OwnerChangeStopError(
						"this owner's encoding is not supported, so it was not added",
					);
				},
				onProgress: (rows) => {
					if (flow?.type === "repair" && flow.step === "applying")
						setFlowIf(generation, { ...flow, chains: rows });
				},
			});
			if (outcome.refusal && !refusal) refusal = outcome.refusal;
			const ok = outcome.progress.every(
				(row) => row.state === "confirmed" || row.state === "skipped",
			);
			results.push({
				owner: step.owner,
				addOn: step.addOn,
				attempted: true,
				ok,
				chains: outcome.progress,
				appliedChainIds: outcome.appliedChainIds,
			});
			if (outcome.appliedChainIds.length > 0) {
				flowDirty = true;
				// The registry's rows are not per network, so there is nothing to bind: the audit trail
				// records the addition and who authorised it (WM-50).
				await api
					.recordOwnerEvent({
						action: "owner-added",
						ownerKind: step.owner.kind,
						owner:
							step.owner.kind === "address" && step.owner.address
								? step.owner.address
								: step.owner.ownerBytes,
						chainIds: outcome.appliedChainIds,
						detail: "repair: added on networks where it was missing",
					})
					.catch((err) =>
						log("repair: audit write failed", (err as Error).message),
					);
			}
			// A failed network (a dismissed passkey prompt, a revert) stops the run: the next owner
			// would only ask for another prompt the user may not want. A refusal costs no prompt.
			if (outcome.progress.some((row) => row.state === "failed"))
				stopped = true;
		}
		setFlowIf(generation, {
			type: "repair",
			step: "done",
			ok: results.every((result) => result.ok),
			results,
			refusal,
		});
	}

	// ── removal (WM-27…WM-32) ───────────────────────────────────────────────────────

	function startRemove(owner: OwnerRow) {
		if (!me || flow) return;
		// WK-19/WM-28: the last remaining owner is refused legibly — there is no construction
		// that reaches `removeLastOwner`, and no flow is opened for it.
		if (state.owners.length <= 1) {
			error =
				"the last remaining credential cannot be removed — that would lock the account forever; add another credential first";
			errorCode = undefined;
			console.error(
				"[giano-wallet-kit:manage] remove refused: last remaining owner (WM-28)",
			);
			notify();
			return;
		}
		const generation = ++flowGeneration;
		setFlow({
			type: "remove",
			step: "confirm",
			owner,
			endsThisSession: owner.isCurrent,
			approve: () => void approveRemove(generation, owner),
			cancel: () => dismissFlow(),
		});
	}

	async function approveRemove(generation: number, owner: OwnerRow) {
		if (!me || generation !== flowGeneration) return;
		const wallet = me.walletAddress;
		setFlow({ type: "remove", step: "applying", chains: [] });
		const outcome = await applyOwnerChange({
			runtimes,
			walletAddress: wallet,
			label: "remove-owner",
			buildData: async (chainRuntime) => {
				// WM-29: the index is read from THIS chain, now — never carried over from the
				// list render or from another chain, where indices can differ.
				const set = await readOwnerSet(chainRuntime.publicClient, wallet);
				const found = set.owners.find(
					(candidate) =>
						candidate.ownerBytes.toLowerCase() ===
						owner.ownerBytes.toLowerCase(),
				);
				if (!found) return null; // not an owner on this chain — nothing to remove here
				if (set.owners.length === 1) {
					// Defence in depth for WM-28: the flow is never offered for the last owner, and
					// the contract would revert with LastOwner anyway — refuse legibly instead of
					// submitting a revert.
					throw new OwnerChangeStopError(
						"this is the last owner on this chain — removal refused",
					);
				}
				return encodeRemoveOwnerAtIndex(found.index, found.ownerBytes);
			},
			onProgress: (rows) => {
				if (flow?.type === "remove" && flow.step === "applying")
					setFlowIf(generation, { ...flow, chains: rows });
			},
		});

		let endedSession = false;
		if (outcome.appliedChainIds.length > 0) {
			flowDirty = true;
			if (owner.credentialId) {
				try {
					// The registry verifies on-chain before believing, then stops issuing sessions
					// for the credential (WM-31) — including this one, if it was removed (WM-30).
					const marked = await api.markCredentialRemoved(owner.credentialId);
					endedSession = marked.removedCurrentSession;
				} catch (err) {
					log(
						"remove-owner: registry mark failed — the chain change stands; the registry will show the divergence",
						(err as Error).message,
					);
					// The passkey in use can no longer sign: end the session here even though
					// wallet-api did not confirm it (WM-30), rather than keep a session that fails.
					if (owner.isCurrent) endedSession = true;
				}
			} else {
				await api
					.recordOwnerEvent({
						action: "owner-removed",
						ownerKind: owner.kind,
						owner:
							owner.kind === "address"
								? (owner.address as string)
								: owner.ownerBytes,
						chainIds: outcome.appliedChainIds,
					})
					.catch((err) =>
						log("remove-owner: audit write failed", (err as Error).message),
					);
			}
		}
		if (endedSession) {
			// The server already revoked the session (WM-30) — drop the local token too.
			await runtime.injection.logout().catch(() => undefined);
			pendingEndedSession = true;
		}
		setFlowIf(generation, {
			type: "remove",
			step: "done",
			ok: outcome.ok,
			endedSession,
			chains: outcome.progress,
			appliedChainIds: outcome.appliedChainIds,
			refusal: outcome.refusal,
		});
	}

	// ── the claim flow: the NEW device's half of a handoff (D8 phase 4, WM-19) ──────

	function startClaimOnThisDevice(code?: string) {
		// A click handler passed straight in hands over its event: that is no code.
		if (typeof code !== "string") code = undefined;
		if (flow) return;
		toClaimInput(++flowGeneration, code ?? "");
	}

	function toClaimInput(generation: number, code: string) {
		let current = code;
		const emit = () =>
			setFlowIf(generation, {
				type: "claim",
				step: "input",
				code: current,
				setCode: (value: string) => {
					current = value;
					emit();
				},
				submit: () => void submitClaim(generation, current.trim()),
			});
		emit();
	}

	async function submitClaim(generation: number, code: string) {
		if (generation !== flowGeneration) return;
		setFlow({ type: "claim", step: "depositing" });
		try {
			const userId = await runtime.injection.encodeUserId(
				crypto.randomUUID().replace(/-/g, ""),
				runtime.factoryAddress,
				ChainType.EVM,
			);
			const deposited = await deposit({
				api,
				claimCode: code,
				userId,
				userName: passkeyName(config.branding.name),
			});
			// This device now holds a passkey: once the other device approves it, the next connect
			// signs in with it, even straight from the app (WM-33). If the other device declines it or
			// the claim expires, that sign-in fails with unknown-credential and the mark is removed
			// (runtimes: onUnknownCredential), so it misleads one connect at most.
			markJoiningPasskeyOnDevice();
			log("claim: passkey created and deposited", {
				fingerprint: deposited.fingerprint,
				walletAddress: deposited.walletAddress,
			});
			// The fingerprint this device displays is computed from the key IT created (WM-20);
			// the user compares it on the authorising device's screen.
			setFlowIf(generation, {
				type: "claim",
				step: "deposited",
				fingerprint: deposited.fingerprint,
				walletAddress: deposited.walletAddress ?? null,
			});
			// Wait for the other device's decision, so a decline is not left unsaid on this screen.
			pollClaim(generation, code, deposited.walletAddress ?? null);
		} catch (err) {
			// The passkey prompt dismissed is the user's choice, not a connection problem.
			const apiCode = isPasskeyPromptCancelled(err)
				? "cancelled"
				: ((err as { code?: string }).code ?? "network");
			log("claim: failed", { code: apiCode, message: (err as Error).message });
			// WM-23: an expired, unknown or already-used code is refused with a machine-readable
			// reason the view keys its copy off — visibly different from a network failure.
			setFlowIf(generation, {
				type: "claim",
				step: "error",
				code: apiCode,
				message: (err as Error).message,
				// A network failure, a cancelled prompt and an unknown code (likely a typo, to correct)
				// keep the code; a code that was used, declined or expired needs a new one.
				retry: () =>
					toClaimInput(
						generation,
						apiCode === "network" ||
							apiCode === "cancelled" ||
							apiCode === "pending-unknown"
							? code
							: "",
					),
			});
		}
	}

	/**
	 * Waits for the authorising device's decision on the passkey this device deposited. The slot is
	 * routed by its claim code, and the claim endpoint answers a slot that is no longer open with its
	 * state (filled: still waiting; consumed: approved and saved; declined; expired) without issuing
	 * a challenge. It shares the per-IP ceremony rate limit, so the interval doubles up to 15 times
	 * the first; a code it no longer knows stops it.
	 *
	 * Expired is not final: a filled slot past its deadline reads as expired, yet the authorising
	 * device may have approved it just before and still binds it once the chain confirms (wallet-api
	 * binds an expired slot). So the expired screen shows, and the poll goes on for
	 * `CLAIM_EXPIRED_GRACE_MS`; a bind meanwhile turns the screen to approved.
	 */
	function pollClaim(
		generation: number,
		code: string,
		walletAddress: Hex | null,
	) {
		// The timer is the controller's, shared by every flow. A deposit that lands after its flow
		// was dismissed starts nothing, and an obsolete tick returns without touching the timer:
		// it may be a newer flow's by then.
		if (generation !== flowGeneration) return;
		stopPolling();
		let delay = pollIntervalMs;
		let expiredAt: number | null = null;
		const next = () => {
			pollTimer = setTimeout(() => void tick(), delay);
			delay = Math.min(delay * 2, pollIntervalMs * 15);
		};
		const settle = (step: "approved" | "declined") => {
			stopPolling();
			log(`claim: the other device's decision: ${step}`);
			// Approved and saved: wallet-api knows this passkey, so the next connect signs in with it.
			if (step === "approved") markPasskeyOnDevice();
			setFlowIf(generation, { type: "claim", step, walletAddress });
		};
		const tick = async () => {
			if (generation !== flowGeneration) return;
			try {
				await api.claimPendingAddition(code);
				// Open again cannot happen once filled; treat it as still waiting.
			} catch (err) {
				if (generation !== flowGeneration) return;
				const apiCode = (err as { code?: unknown }).code;
				if (apiCode === "pending-consumed") return settle("approved");
				if (apiCode === "pending-declined") return settle("declined");
				if (apiCode === "pending-expired") {
					if (expiredAt === null) {
						expiredAt = Date.now();
						log("claim: the code expired; still checking for a late approval");
						setFlowIf(generation, {
							type: "claim",
							step: "expired",
							walletAddress,
						});
					}
					if (Date.now() - expiredAt >= CLAIM_EXPIRED_GRACE_MS) {
						log("claim: no approval after the code expired");
						return stopPolling();
					}
				}
				if (apiCode === "pending-unknown") {
					// Nothing more can be learnt: leave the waiting screen as it is.
					stopPolling();
					return;
				}
				// pending-already-filled is "still waiting"; a network failure or a 429 retries later.
			}
			if (generation !== flowGeneration) return;
			next();
		};
		next();
	}

	/**
	 * The one sign-in on the wallet origin: discoverable, so the browser lists every passkey this
	 * device holds, and the one the user picks names its own user and wallet. Asking only for the
	 * passkeys of the user this device last knew would hide a passkey added from another device.
	 */
	function signInWithHeldPasskey() {
		return withBusy(async () => {
			const result = await runtime.injection.signInWithExistingPasskey();
			log("signed in", { walletAddress: result.walletAddress });
			// The passkey may belong to another wallet than the account a provider still holds.
			await clearAccounts();
			await load();
		});
	}

	/**
	 * Creates a passkey and a new wallet: the connect a device with no wallet makes. The sign-in is
	 * for a passkey the device holds, so a new user needs this path.
	 */
	function createWallet() {
		return withBusy(async () => {
			await clearAccounts();
			await runtime.provider.request({
				method: "eth_requestAccounts",
				params: [{ connectChoice: "new" }],
			} as never);
			await load();
		});
	}

	/**
	 * Drops every runtime's in-memory account, so the next owner change restores the account of the
	 * session in force (ensureAccount) instead of signing from one left over from another wallet.
	 */
	async function clearAccounts() {
		await Promise.all(
			runtimes.servedChainIds.map((chainId) =>
				clearAccount(runtimes.runtimeFor(chainId)),
			),
		);
	}

	// ── member invites (openspec member-invites) ─────────────────────────────────────

	/** The invite list from wallet-api, or the one shown before when it cannot be read. */
	async function refreshedInvites(): Promise<PendingInviteRow[]> {
		try {
			const rows = (await api.listInvites()).map(inviteRow);
			invitesKnown = true;
			return rows;
		} catch (err) {
			if (isSessionEndedError(err)) throw err;
			invitesKnown = false;
			log("invites could not be listed", (err as Error).message);
			return invites;
		}
	}

	async function createInvite(
		label: string,
	): Promise<{ inviteUrl: string; expiresAt: string }> {
		// This controller runs on the wallet origin, which is what the member opens. Checked before
		// the invite opens: on an opaque origin there is no link to give, and the token would be lost.
		const origin = walletOrigin ?? globalThis.location.origin;
		if (!origin || origin === "null") {
			throw new Error(
				"member invites need the wallet's own origin, and this page has none",
			);
		}
		const created = await api.openInvite(label);
		log("invite: opened", { id: created.id, expiresAt: created.expiresAt });
		invites = await refreshedInvites();
		notify();
		return {
			inviteUrl: inviteUrl(origin, created.inviteToken),
			expiresAt: created.expiresAt,
		};
	}

	function startApproveInvite(id: string) {
		if (!me || flow) return;
		const invite = invites.find((row) => row.id === id);
		if (invite?.status !== "filled" || !invite.publicKey || !invite.fingerprint)
			return;
		void openInviteReview(
			++flowGeneration,
			invite,
			invite.publicKey,
			invite.fingerprint,
		);
	}

	/**
	 * Opens the review with the tenant's setting of now, not the one of the last load or of when the
	 * invite was made: the member's screen follows the setting too, so both show the fingerprint or
	 * neither does. When it cannot be read, the review asks for the comparison.
	 */
	async function openInviteReview(
		generation: number,
		invite: PendingInviteRow,
		publicKey: { x: Hex; y: Hex },
		fingerprint: string,
	) {
		setFlow({ type: "invite", step: "preparing" });
		const setting = await fingerprintCheckNow();
		if (generation !== flowGeneration) return;
		if (setting === "session-ended") {
			endRefusedSession();
			return;
		}
		confirmInvite(
			generation,
			invite,
			publicKey,
			fingerprint,
			setting !== "off",
		);
	}

	/** Shows the review of a member's passkey, with the fingerprint to compare or without it. */
	function confirmInvite(
		generation: number,
		invite: PendingInviteRow,
		publicKey: { x: Hex; y: Hex },
		fingerprint: string,
		fingerprintCheck: boolean,
	) {
		setFlowIf(generation, {
			type: "invite",
			step: "confirm",
			invite,
			fingerprint,
			fingerprintCheck,
			warning: fingerprintCheck
				? INVITE_APPROVAL_WARNING
				: INVITE_APPROVAL_WARNING_NO_FINGERPRINT,
			approve: () => void approveInvite(generation, invite, publicKey),
			decline: () => {
				// Only from the confirm screen: once Approve or Decline was pressed, a second press
				// does nothing. Declining ends any approval this screen started.
				if (generation !== flowGeneration) return;
				if (flow?.type !== "invite" || flow.step !== "confirm") return;
				const declining = ++flowGeneration;
				setFlow({ type: "invite", step: "preparing" });
				void declineInvite(declining, invite.id);
			},
			back: () => {
				if (generation === flowGeneration) dismissFlow();
			},
		});
	}

	async function approveInvite(
		generation: number,
		invite: PendingInviteRow,
		publicKey: { x: Hex; y: Hex },
	) {
		if (!me || generation !== flowGeneration) return;
		// One approval per screen: the first press moves past the buttons, so a second does nothing.
		if (flow?.type !== "invite" || flow.step !== "confirm") return;
		const { fingerprint, fingerprintCheck } = flow;
		setFlow({ type: "invite", step: "preparing" });
		const wallet = me.walletAddress;
		// The same owner addition as the add flows: refused only when every chain refuses.
		const preflight = await preflightManagementOnAnyChain({
			runtimes,
			walletAddress: wallet,
		});
		if (generation !== flowGeneration) return;
		if (preflight.state === "session-ended") {
			endRefusedSession();
			return;
		}
		if (preflight.state === "refused") {
			setFlowIf(generation, refusedFlow(preflight));
			return;
		}
		const stop = preflightStop(preflight);
		if (stop) {
			setFlowIf(generation, { type: "invite", step: "error", ...stop });
			return;
		}
		// The list may be old: read the invite again, and sign only for the key on screen, still
		// waiting. Cancelled, declined or expired since, it is never written on-chain.
		const changed = await inviteChangedSince(invite, publicKey);
		if (generation !== flowGeneration) return;
		if (changed === "session-ended") {
			endRefusedSession();
			return;
		}
		if (changed) {
			flowDirty = true;
			setFlowIf(generation, {
				type: "invite",
				step: "error",
				message: changed,
			});
			return;
		}
		// The review may have been open for long. Approved with no fingerprint on screen, the setting is
		// read again: a check turned on since takes the admin back to the review, now with the fingerprint.
		if (!fingerprintCheck) {
			const setting = await fingerprintCheckNow();
			if (generation !== flowGeneration) return;
			if (setting === "session-ended") {
				endRefusedSession();
				return;
			}
			if (setting === "unknown") {
				setFlowIf(generation, {
					type: "invite",
					step: "error",
					message:
						"The account's settings could not be checked, so nothing was added. Try again.",
				});
				return;
			}
			if (setting === "on") {
				log("invite: the fingerprint check was turned on, reviewing again", {
					id: invite.id,
				});
				// A new generation: only a press on the new review approves it.
				confirmInvite(++flowGeneration, invite, publicKey, fingerprint, true);
				return;
			}
		}
		setFlow({ type: "invite", step: "applying", chains: [] });
		// The same add-owner step as a second device: the admin's passkey signs, on every chain.
		const outcome = await applyOwnerChange({
			runtimes,
			walletAddress: wallet,
			label: "add-owner",
			buildData: async () => encodeAddOwnerPublicKey(publicKey.x, publicKey.y),
			onProgress: (rows) => {
				if (flow?.type === "invite" && flow.step === "applying")
					setFlowIf(generation, { ...flow, chains: rows });
			},
		});
		let saved = true;
		if (outcome.appliedChainIds.length > 0) {
			flowDirty = true;
			// The label names the passkey (wallet-api's default for an invite).
			saved = await bindAdded(invite.id, outcome.appliedChainIds, () => "");
		}
		let retrying = false;
		const done = (saveFailed: boolean): ManagementFlow => ({
			type: "invite",
			step: "done",
			ok: outcome.ok && !saveFailed,
			chains: outcome.progress,
			appliedChainIds: outcome.appliedChainIds,
			refusal: outcome.refusal,
			...(saveFailed
				? {
						saveFailed: true,
						retrying,
						retrySave: () => {
							if (retrying) return;
							retrying = true;
							setFlowIf(generation, done(true));
							void (async () => {
								const retried = await bindAdded(
									invite.id,
									outcome.appliedChainIds,
									() => "",
								);
								retrying = false;
								setFlowIf(generation, done(!retried));
							})();
						},
					}
				: {}),
		});
		setFlowIf(generation, done(!saved));
	}

	/**
	 * Why an invite can no longer be approved as listed, or null when it still waits with the same
	 * key: read from wallet-api now, never from the list.
	 */
	async function inviteChangedSince(
		invite: PendingInviteRow,
		publicKey: { x: Hex; y: Hex },
	): Promise<string | "session-ended" | null> {
		try {
			const current = await api.getPendingAddition(invite.id);
			const sameKey =
				current.publicKey?.x.toLowerCase() === publicKey.x.toLowerCase() &&
				current.publicKey?.y.toLowerCase() === publicKey.y.toLowerCase();
			if (current.status === "filled" && sameKey) return null;
			return "This invite changed since it was listed: it was cancelled, declined or expired. Nothing was added.";
		} catch (err) {
			if (isSessionEndedError(err)) return "session-ended";
			const code = (err as { code?: unknown }).code;
			if (code === "invites-not-enabled")
				return "Member invites were turned off for this account. Nothing was added.";
			return "The invite could not be checked, so nothing was added. Try again.";
		}
	}

	/**
	 * The tenant's fingerprint check as wallet-api has it now; `me` then follows it. Only an explicit
	 * false is off.
	 */
	async function fingerprintCheckNow(): Promise<
		"on" | "off" | "unknown" | "session-ended"
	> {
		try {
			const { tenant } = (await api.me()) as Me;
			if (me) me = { ...me, tenant };
			return tenant?.memberInvites.fingerprintCheck === false ? "off" : "on";
		} catch (err) {
			if (isSessionEndedError(err)) return "session-ended";
			log("invite: the settings could not be read", (err as Error).message);
			return "unknown";
		}
	}

	async function declineInvite(generation: number, id: string) {
		// The admin refuses the member's key: the alertable decline, as for a fingerprint mismatch.
		try {
			await api.declinePendingAddition(id, "fingerprint-mismatch");
		} catch (err) {
			if (isSessionEndedError(err)) {
				endRefusedSession();
				return;
			}
			log("invite: decline failed", (err as Error).message);
			flowDirty = true;
			setFlowIf(generation, {
				type: "invite",
				step: "error",
				message:
					"The invite could not be declined, so it can still be approved. Try again.",
			});
			return;
		}
		log("invite: declined — nothing added", { id });
		flowDirty = true;
		setFlowIf(generation, { type: "invite", step: "declined" });
	}

	async function cancelInvite(id: string): Promise<boolean> {
		const ok = await api
			.declinePendingAddition(id, "cancelled")
			.then(() => true)
			.catch(() => false);
		invites = await refreshedInvites().catch(() => invites);
		notify();
		return ok;
	}

	function joinFromInvite(inviteToken: string) {
		if (flow) return;
		const generation = ++flowGeneration;
		// A link a mail client broke (a character added or cut): nothing to ask wallet-api about.
		if (!isInviteToken(inviteToken)) {
			setFlow({
				type: "join",
				step: "error",
				code: "invite-invalid",
				message: "the invite link is not valid",
			});
			return;
		}
		setFlow({ type: "join", step: "checking" });
		void (async () => {
			try {
				const { state, fingerprintCheck } = await api.readInvite(inviteToken);
				if (generation !== flowGeneration) return;
				if (state === "open") {
					setFlowIf(generation, {
						type: "join",
						step: "ready",
						start: () =>
							void createForInvite(generation, inviteToken, fingerprintCheck),
					});
					return;
				}
				// A passkey was set up from this link earlier. Only the device that set it up waits for
				// the approval; anywhere else, the link was used by someone else, which the member must
				// tell the admin before it is approved (member-invites design D2). With storage blocked,
				// nothing can be told, and the device waits as before.
				const here = await inviteJoinOnDevice(inviteToken);
				if (generation !== flowGeneration) return;
				if (state === "waiting") {
					if (here === null) {
						setFlowIf(generation, {
							type: "join",
							step: "error",
							code: "invite-already-used",
							message:
								"This invite link was already used to set up a passkey. If that was not you, tell your account's admin not to approve it.",
						});
						return;
					}
					setFlowIf(generation, {
						type: "join",
						step: "waiting",
						fingerprint: here === "unknown" ? null : here.fingerprint,
						fingerprintCheck,
						// The label the claim gave when the passkey was set up, remembered with it.
						label: here === "unknown" ? null : here.label,
						walletAddress: null,
					});
					pollInvite(generation, inviteToken);
					return;
				}
				if (state === "approved") {
					await settleApprovedJoin(inviteToken, here);
					setFlowIf(generation, {
						type: "join",
						step: "approved",
						onThisDevice: here !== null && here !== "unknown",
					});
					return;
				}
				if (here !== null && here !== "unknown")
					await forgetInviteJoin(inviteToken);
				setFlowIf(generation, { type: "join", step: state });
			} catch (err) {
				joinError(generation, inviteToken, err);
			}
		})();
	}

	async function createForInvite(
		generation: number,
		inviteToken: string,
		fingerprintCheck: boolean,
	) {
		if (generation !== flowGeneration) return;
		setFlow({ type: "join", step: "creating" });
		try {
			const userId = await runtime.injection.encodeUserId(
				crypto.randomUUID().replace(/-/g, ""),
				runtime.factoryAddress,
				ChainType.EVM,
			);
			const deposited = await deposit({
				api,
				inviteToken,
				userId,
				// Named after the label the admin gave the invite.
				userName: (_walletAddress, label) =>
					passkeyName(config.branding.name, label ?? undefined),
			});
			log("join: passkey created and waiting for approval", {
				fingerprint: deposited.fingerprint,
			});
			// This device holds the passkey: what lets it wait, and be marked once approved, even if
			// the member comes back days later (member-invites).
			await recordInviteJoin(
				inviteToken,
				deposited.fingerprint,
				deposited.label,
			);
			markJoiningPasskeyOnDevice(Date.now(), INVITE_JOIN_WINDOW_MS);
			setFlowIf(generation, {
				type: "join",
				step: "waiting",
				fingerprint: deposited.fingerprint,
				fingerprintCheck,
				label: deposited.label,
				walletAddress: deposited.walletAddress ?? null,
			});
			pollInvite(generation, inviteToken);
		} catch (err) {
			joinError(generation, inviteToken, err);
		}
	}

	/** Marks this device once the passkey it set up was approved, and drops the invite record. */
	async function settleApprovedJoin(
		inviteToken: string,
		here: { fingerprint: string } | null | "unknown",
	) {
		if (here === null) return; // set up elsewhere: this device holds no passkey of the wallet
		markPasskeyOnDevice();
		await forgetInviteJoin(inviteToken);
	}

	/**
	 * Waits for the admin's decision on the passkey this device set up. An invite can wait days, and
	 * the status endpoint shares the per-IP ceremony rate limit, so the interval doubles up to 15
	 * times the first; a refusal that will not change (unknown, or invites turned off) stops it.
	 */
	function pollInvite(generation: number, inviteToken: string) {
		stopPolling();
		let delay = pollIntervalMs;
		const next = () => {
			pollTimer = setTimeout(() => void tick(), delay);
			delay = Math.min(delay * 2, pollIntervalMs * 15);
		};
		const tick = async () => {
			if (generation !== flowGeneration) return stopPolling();
			let state: MemberInviteState | null = null;
			let fingerprintCheck = true;
			try {
				({ state, fingerprintCheck } = await api.readInvite(inviteToken));
			} catch (err) {
				if (generation !== flowGeneration) return stopPolling();
				const code = (err as { code?: unknown }).code;
				const status = (err as { status?: unknown }).status;
				if (status === 404 || code === "invites-not-enabled") {
					stopPolling();
					joinError(generation, inviteToken, err);
					return;
				}
				return next(); // a network failure or a 429: try again, later
			}
			if (generation !== flowGeneration) return stopPolling();
			if (state === "approved") {
				stopPolling();
				// This device set up the passkey: its next connect signs in with it.
				await settleApprovedJoin(inviteToken, { fingerprint: "" });
				setFlowIf(generation, {
					type: "join",
					step: "approved",
					onThisDevice: true,
				});
			} else if (state === "declined" || state === "expired") {
				stopPolling();
				await forgetInviteJoin(inviteToken);
				setFlowIf(generation, { type: "join", step: state });
			} else {
				// The admin is shown the setting of now, so the member's screen follows it: a check turned
				// on while they wait needs the fingerprint here to compare with.
				if (
					flow?.type === "join" &&
					flow.step === "waiting" &&
					flow.fingerprintCheck !== fingerprintCheck
				)
					setFlowIf(generation, { ...flow, fingerprintCheck });
				next();
			}
		};
		next();
	}

	function joinError(generation: number, inviteToken: string, err: unknown) {
		const code = failureCode(err);
		log("join: failed", { code, message: (err as Error).message });
		setFlowIf(generation, {
			type: "join",
			step: "error",
			code,
			message: (err as Error).message,
			...(FINAL_JOIN_CODES.has(code)
				? {}
				: {
						retry: () => {
							flow = null;
							joinFromInvite(inviteToken);
						},
					}),
		});
	}

	// ── lifecycle ───────────────────────────────────────────────────────────────────

	/**
	 * Asks wallet-api which on-chain passkey owners with no registry row are passkeys whose save
	 * failed. Only what the owner list offers to save: when it fails, the list still renders, and
	 * says it could not check.
	 */
	async function loadUnsaved() {
		const registered = new Set(
			credentials.map((credential) =>
				publicKeyOwnerBytes(
					credential.publicKeyX,
					credential.publicKeyY,
				).toLowerCase(),
			),
		);
		const keys = new Map<string, { x: Hex; y: Hex }>();
		for (const chain of chainSets)
			for (const owner of chain.set?.owners ?? [])
				if (
					owner.kind === "passkey" &&
					owner.publicKey &&
					!registered.has(owner.ownerBytes.toLowerCase())
				)
					keys.set(owner.ownerBytes.toLowerCase(), owner.publicKey);
		unsavedUnknown = false;
		if (keys.size === 0) {
			unsaved = [];
			return;
		}
		try {
			unsaved = await api.listUnsavedAdditions([...keys.values()].slice(0, 50));
		} catch (err) {
			if (isSessionEndedError(err)) throw err;
			log("unsaved passkeys could not be listed", (err as Error).message);
			unsaved = [];
			unsavedUnknown = true;
		}
	}

	async function saveUnsaved(
		row: OwnerRow,
		name?: string | null,
	): Promise<boolean> {
		const addition = unsaved.find(
			(candidate) =>
				publicKeyOwnerBytes(
					candidate.publicKey.x,
					candidate.publicKey.y,
				).toLowerCase() === row.ownerBytes.toLowerCase(),
		);
		if (!me || !addition) return false;
		// The chains that list it now: wallet-api binds only what a named chain confirms.
		const chainIds = chainSets
			.filter((chain) =>
				chain.set?.owners.some(
					(owner) =>
						owner.ownerBytes.toLowerCase() === row.ownerBytes.toLowerCase(),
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
			if ((err as { code?: unknown }).code !== "pending-consumed") {
				// A refused session already moved the user to sign-in with its own notice.
				if (!isSessionEndedError(err))
					log("saving an unsaved passkey failed", (err as Error).message);
				return false;
			}
		}
		unsavedNames.delete(addition.id);
		await load();
		return true;
	}

	function dismissFlow() {
		flowGeneration++; // invalidate any in-flight continuation of the dismissed flow
		stopPolling();
		if (activeSlot && !activeSlot.settled) {
			// An abandoned slot is declined so it cannot be consumed later; a cancel, not a
			// refused fingerprint, so it raises no WM-52 alert.
			void api
				.declinePendingAddition(activeSlot.id, "cancelled")
				.catch(() => undefined);
		}
		activeSlot = null;
		flow = null;
		if (pendingEndedSession) {
			pendingEndedSession = false;
			flowDirty = false;
			resetToSignedOut();
			notify();
			return;
		}
		const reload = flowDirty;
		flowDirty = false;
		notify();
		if (reload) void load();
	}

	return {
		get state() {
			return state;
		},
		get flow() {
			return flow;
		},
		subscribe(listener) {
			watchSession();
			listeners.add(listener);
			listener(state);
			return () => listeners.delete(listener);
		},
		load,

		signIn: () => signInWithHeldPasskey(),
		signInWithExistingPasskey: () => signInWithHeldPasskey(),
		createWallet,

		logout: () =>
			withBusy(async () => {
				await runtime.injection.logout();
				await clearAccounts();
				resetToSignedOut();
				notice = null;
			}),

		logoutAll: () =>
			withBusy(async () => {
				notice = null;
				const confirmed = await runtime.injection.logoutAll();
				await clearAccounts();
				resetToSignedOut();
				// A session wallet-api had already ended was refused, not unreachable: "Your session
				// ended" stays, rather than "try again once you're back online".
				if (notice !== "session-ended")
					notice = confirmed
						? "signed-out-everywhere"
						: "signed-out-everywhere-unconfirmed";
			}),

		saveUnsaved,
		rename: (credentialId, name) =>
			attempt(async () => {
				await api.renameCredential(credentialId, name);
				log("credential renamed", { credentialId, name });
				await load();
			}),

		startAddThisDevice: () => startAdd("this-device"),
		startAddSecondDevice: () => startAdd("second-device"),
		startAddAddress,
		startRemove,
		startRepairOwners,
		startClaimOnThisDevice,
		createInvite,
		startApproveInvite,
		cancelInvite,
		joinFromInvite,
		dismissFlow,

		destroy() {
			stopPolling();
			listeners.clear();
			unwatchSession?.();
			unwatchSession = null;
		},
	};
}
