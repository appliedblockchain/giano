import {
	ChainType,
	createWalletManagementApi,
	depositPasskeyIntoPendingAddition,
	encodeAddOwnerAddress,
	encodeAddOwnerPublicKey,
	encodeRemoveOwnerAtIndex,
	isSessionEndedError,
	type OwnerSet,
	ownerFingerprint,
	ownerSetsDiverge,
	type PasskeyAddedFrom,
	type PasskeyStorage,
	publicKeyOwnerBytes,
	type RegistryCredential,
	readOwnerSet,
	type SponsorshipRefusalReason,
	type UnsavedAddition,
	type WalletManagementApi,
} from "@appliedblockchain/giano-wallet-core";
import { type Address, getAddress, type Hex, isAddress } from "viem";
import type { WalletConfig } from "../config";
import { pairingUrl } from "../pairing";
import { markJoiningPasskeyOnDevice, passkeyName } from "../passkey-on-device";
import type { SponsorshipPreflight, WalletRuntimes } from "../runtimes";
import {
	applyOwnerChange,
	type ChainProgress,
	clearAccount,
} from "./apply-owner-change";
import { type ManagementPreflight, preflightManagement } from "./preflight";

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
			decline: () => void;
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
	| { type: "add"; step: "error"; message: string }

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
	| { type: "address"; step: "error"; message: string }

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
	| { type: "remove"; step: "error"; message: string }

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
	  } // now compare on device A
	| {
			type: "claim";
			step: "error";
			code: string;
			message: string;
			retry: () => void;
	  } // actionable, distinct from a network error

	// a sponsorship refusal met before any passkey prompt (WM-48, WM-49, WK-13)
	| {
			type: "refused";
			reason: SponsorshipRefusalReason;
			message: string;
			back: () => void;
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
	 * The NEW device's side of a handoff. `code` fills the claim code in, as when the device opened a
	 * pairing link (PS-2, see claimCodeFromUrl); the user still confirms before the passkey is created.
	 */
	startClaimOnThisDevice: (code?: string) => void;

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
	/** Testing seams only — never set in production code. */
	internals?: {
		api?: WalletManagementApi;
		depositPasskey?: typeof depositPasskeyIntoPendingAddition;
	};
};

type Me = { externalUserId: string; walletAddress: Hex; credentialId: string };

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
	return flow.type === "claim";
}

/** WM-26: what an added account is granted, stated plainly. Tenants may word their own. */
const GRANT_NOTICE =
	"This account gains full and equal control of your wallet — no threshold, no limit. " +
	"It can also act directly on-chain, outside the app's relay: those transactions are not covered by the relay's " +
	"policy checks or its audit trail, and it pays its own gas for them.";

export function createManagementController({
	runtimes,
	config,
	pollIntervalMs = 2000,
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
	let notice: ManagementNotice | null = null;
	let flow: ManagementFlow | null = null;
	/** True once the active flow changed the wallet — dismissing it reloads the set. */
	let flowDirty = false;
	/** The removal ended this session — resolved into signed-out when the flow is dismissed. */
	let pendingEndedSession = false;
	/** The open pending-addition slot, declined if the flow is abandoned before it settles. */
	let activeSlot: { id: string; settled: boolean } | null = null;
	let pollTimer: ReturnType<typeof setInterval> | null = null;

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

		return {
			view,
			walletAddress: me?.walletAddress ?? null,
			owners: shownOwners,
			strays,
			divergent,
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
			notice,
		};
	}

	function stopPolling() {
		if (pollTimer) {
			clearInterval(pollTimer);
			pollTimer = null;
		}
	}

	function resetToSignedOut() {
		me = null;
		signedOut = true;
		credentials = [];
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
		loading = true;
		error = null;
		notify();
		try {
			const current = (await api.me()) as Me;
			me = current;
			signedOut = false;
			notice = null;
			credentials = await api.listCredentials();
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
				log("load failed", message);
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
		notify();
		try {
			await action();
			return true;
		} catch (err) {
			// a refused session already moved the user to sign-in with its own notice
			if (!isSessionEndedError(err)) {
				error = (err as Error).message;
				log("action failed", error);
			}
			return false;
		} finally {
			busy = false;
			notify();
		}
	}

	/**
	 * Why a change must stop before any passkey prompt, beyond a refusal: sponsorship could not be
	 * checked, or this device could not load the wallet's account. Null when the change can go on.
	 * A session that ended is not here: it signs the user out (`endRefusedSession`).
	 */
	const preflightStop = (preflight: ManagementPreflight) =>
		preflight.state === "unavailable"
			? `Sponsorship could not be checked right now, so nothing was sent and no passkey was used. Try again in a moment. (${preflight.message})`
			: preflight.state === "no-account"
				? "This device could not load your wallet, so nothing was sent and no passkey was used. Sign out, sign in again, then retry."
				: null;

	const refusedFlow = (refusal: SponsorshipRefusal): ManagementFlow => ({
		type: "refused",
		reason: refusal.reason,
		message: refusal.message,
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
				// Refusal BEFORE any passkey ceremony (WM-68, WK-13).
				const preflight = await preflightManagement({
					runtime,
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
					setFlowIf(generation, { type: "add", step: "error", message: stop });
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
						// Named after the wallet it joins, so the picker tells it from the others.
						userName: passkeyName(config.branding.name, wallet),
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
				});
				log(`add(${mode}): failed`, (err as Error).message);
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
			const preflight = await preflightManagement({
				runtime,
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
					message: stop,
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

	// ── removal (WM-27…WM-32) ───────────────────────────────────────────────────────

	function startRemove(owner: OwnerRow) {
		if (!me || flow) return;
		// WK-19/WM-28: the last remaining owner is refused legibly — there is no construction
		// that reaches `removeLastOwner`, and no flow is opened for it.
		if (state.owners.length <= 1) {
			error =
				"the last remaining credential cannot be removed — that would lock the wallet forever; add another credential first";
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
					throw new Error(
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
				// Named after the wallet it joins, so the picker tells it from the others.
				userName: (walletAddress) =>
					passkeyName(config.branding.name, walletAddress),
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
		} catch (err) {
			const apiCode = (err as { code?: string }).code ?? "network";
			log("claim: failed", { code: apiCode, message: (err as Error).message });
			// WM-23: an expired, unknown or already-used code is refused with a machine-readable
			// reason the view keys its copy off — visibly different from a network failure.
			setFlowIf(generation, {
				type: "claim",
				step: "error",
				code: apiCode,
				message: (err as Error).message,
				// A network failure keeps the code to try again; a refused code needs a new one.
				retry: () =>
					toClaimInput(generation, apiCode === "network" ? code : ""),
			});
		}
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
		startClaimOnThisDevice,
		dismissFlow,

		destroy() {
			stopPolling();
			listeners.clear();
			unwatchSession?.();
			unwatchSession = null;
		},
	};
}
