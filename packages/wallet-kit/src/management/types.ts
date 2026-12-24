import type {
	depositPasskeyIntoPendingAddition,
	PasskeyAddedFrom,
	PasskeyStorage,
	SponsorshipRefusalReason,
	TenantCapabilities,
	WalletManagementApi,
} from "@appliedblockchain/giano-wallet-core";
import type { Address, Hex } from "viem";
import type { WalletConfig } from "../config";
import type { SponsorshipPreflight, WalletRuntimes } from "../runtimes";
import type { ChainProgress } from "./apply-owner-change";
import type { OwnerPresence, RepairPlan, RepairStep } from "./repair";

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
	/**
	 * The deployed, readable networks that do not list this owner: where it cannot act for the
	 * account. The same join as `ManagementState.ownerPresence`, carried on the row. Empty when
	 * every such network lists it, and for a row that is on no network at all.
	 */
	missingOn: OwnerPresence["missingOn"];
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
	/**
	 * The owner bytes of the member's passkey, as an `OwnerRow` spells them: what the invite is
	 * matched to an owner by, once approved on-chain. Null while open.
	 */
	ownerBytes: Hex | null;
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
	/**
	 * The current step of the current flow, or null when none is open: `view` is "flow" exactly
	 * when it is set. A new object at every change of step, like the state itself.
	 */
	flow: ManagementFlow | null;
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

/**
 * The `error` step of every flow: a wallet can render it from these fields without knowing which
 * flow failed.
 */
export type FlowError = {
	step: "error";
	/**
	 * What failed. With `KIT_MESSAGE_CODE`, the kit wrote `message` for the user and a wallet can
	 * show it as it is. With any other code, `message` is, or contains, raw text from a service, a
	 * network or the browser: the code is wallet-api's own, a sponsorship refusal's reason, or the
	 * kind of failure ("cancelled", "rate-limited", "unavailable", "network", see `failureCode`), and
	 * a wallet words the failure itself.
	 */
	code: string;
	message: string;
	/** Tries again from the step that failed. Present only where trying again can change the answer. */
	retry?: () => void;
};

/**
 * The code of an `error` step that no service, network or browser failure caused: the kit stopped
 * the flow itself and wrote the step's `message` for the user.
 */
export const KIT_MESSAGE_CODE: string = "kit-message";

/** The `done` step of every flow that applied an owner change. */
export type FlowDone = {
	step: "done";
	/** True when the change reached every network it was meant for (and, for a new passkey, was saved). */
	ok: boolean;
	/** One row per network the change was tried on, as it ended. */
	chains: ChainProgress[];
	/** The networks where the change is confirmed. */
	appliedChainIds: number[];
	/** Set when sponsorship refused the change on a network. */
	refusal?: SponsorshipRefusal;
};

/**
 * What the `done` step of a flow that adds a passkey says about saving it. The owner can be added
 * on-chain while wallet-api did not record the passkey, so the new device cannot sign in yet:
 * `saveFailed` is then true and `retrySave` tries again. `retrySave` is absent once saved, and does
 * nothing while a retry is running, which `retrying` reports.
 */
export type FlowSave = {
	saveFailed?: boolean;
	retrySave?: () => void;
	retrying?: boolean;
};

/**
 * A step of a flow as the flow's own code describes it. The controller adds `dismiss` when the step
 * becomes the current flow, so it is the same action on every step.
 */
export type ManagementFlowStep =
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
			/**
			 * The fingerprints differ: declined, counted and alertable (WM-52). Not the same as
			 * `dismiss`, which is the user not wanting this addition after all (not theirs, started by
			 * mistake): that cancels the slot and is not counted as a mismatch. On the same-device flow
			 * there is no second screen to differ from, so `decline` cancels as well.
			 */
			decline: () => void;
	  }
	| { type: "add"; step: "applying"; chains: ChainProgress[] } // per-chain progress (WM-44)
	| ({ type: "add" } & FlowDone & FlowSave)
	| { type: "add"; step: "declined" }
	| { type: "add"; step: "expired" }
	| ({ type: "add" } & FlowError)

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
			/** Returns to the `input` step with the address as typed. Leaving the flow is `dismiss`. */
			back: () => void;
	  }
	| { type: "address"; step: "applying"; chains: ChainProgress[] }
	| ({ type: "address" } & FlowDone)
	| ({ type: "address" } & FlowError)

	// remove
	| {
			type: "remove";
			step: "confirm";
			owner: OwnerRow;
			endsThisSession: boolean;
			approve: () => void;
	  }
	| { type: "remove"; step: "applying"; chains: ChainProgress[] }
	| ({
			type: "remove";
			/** True when the removed passkey was the one in use: dismissing the step signs out. */
			endedSession: boolean;
	  } & FlowDone)
	| ({ type: "remove" } & FlowError)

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
	/** Actionable, distinct from a network error: `retry` is always there, back to the code input. */
	| ({ type: "claim" } & FlowError)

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
			/**
			 * Refuses the member's passkey, as a fingerprint that does not match: the invite closes and
			 * nothing is added. `dismiss` leaves the invite waiting.
			 */
			decline: () => void;
	  }
	/** Reading the tenant's setting before the review; or, after Approve or Decline, checking before anything is signed, or declining. */
	| { type: "invite"; step: "preparing" }
	| { type: "invite"; step: "applying"; chains: ChainProgress[] }
	| ({ type: "invite" } & FlowDone & FlowSave)
	| { type: "invite"; step: "declined" }
	| ({ type: "invite" } & FlowError)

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
	/**
	 * `retry` checks the invite again. It is absent when the answer is final and a retry could only
	 * repeat it (`FINAL_JOIN_CODES`): a link that is not valid or unknown, one someone else used, an
	 * invite declined, expired or already approved, or invites turned off.
	 */
	| ({ type: "join" } & FlowError)

	// a sponsorship refusal met before any passkey prompt (WM-48, WM-49, WK-13)
	| {
			type: "refused";
			step: "refused";
			reason: SponsorshipRefusalReason;
			message: string;
			/** The rules wallet-api evaluated; a failed `paymaster-tenant` narrows the copy. */
			ruleResults: SponsorshipRefusal["ruleResults"];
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
	/**
	 * `ok` is true when every owner was added on every network planned for it. `chains` holds the
	 * rows of every owner in turn, so a network is there once per owner added on it; `results` has
	 * the same rows by owner.
	 */
	| ({ type: "repair"; results: RepairResult[] } & FlowDone)
	| ({ type: "repair" } & FlowError);

/**
 * The current step of the current flow. Every step has `type`, `step` and `dismiss`.
 *
 * `dismiss` leaves the flow, from any step: it cancels a pending addition that is not settled, so
 * its code cannot be used later (a cancel, not a fingerprint mismatch: no WM-52 alert), stops what
 * the flow was waiting for, reads the owner set again when the flow changed it, and signs out when
 * the flow removed the passkey in use. A wallet with no view for a flow can still offer a working
 * way out from it.
 */
export type ManagementFlow = ManagementFlowStep & {
	dismiss: () => void;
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
	/** The state last emitted. Its `flow` is the current step of the current flow. */
	readonly state: ManagementState;
	subscribe: (listener: (state: ManagementState) => void) => () => void;
	load: () => Promise<void>;

	// ── sign-in (WM-57) ──
	/**
	 * Signs in with whichever passkey this device holds for the wallet origin (discoverable): one
	 * that made its wallet or one added to a wallet from another device alike. Every passkey the
	 * kit creates is discoverable (WK-20), so the browser can always list it.
	 */
	signIn: () => Promise<void>;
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

	// ── start a flow (each drives its own sub-state through `state.flow`; leave one with its `dismiss`) ──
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

	/** Stops timers and drops listeners (idempotent — a remount may subscribe again). */
	destroy: () => void;
};

export type CreateManagementControllerOptions = {
	runtimes: WalletRuntimes;
	config: Pick<WalletConfig, "walletApiUrl" | "branding">;
	/** How often the authorising device polls an open handoff slot (D8 phase 5). */
	pollIntervalMs?: number;
	/**
	 * The wallet origin: where every link the controller hands out points, the invite links and the
	 * pairing links alike. Defaults to this page's origin, which is the wallet origin when the
	 * controller runs in the wallet's own page.
	 */
	walletOrigin?: string;
	/** Testing seams only — never set in production code. */
	internals?: {
		api?: WalletManagementApi;
		depositPasskey?: typeof depositPasskeyIntoPendingAddition;
	};
};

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
