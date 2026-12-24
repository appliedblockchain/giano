import type {
	depositPasskeyIntoPendingAddition,
	WalletManagementApi,
} from "@appliedblockchain/giano-wallet-core";
import type { WalletConfig } from "../config";
import type { WalletRuntime, WalletRuntimes } from "../runtimes";
import { clearAccount } from "./apply-owner-change";
import { computeState, type ManagementData } from "./owner-rows";
import { createPoller, type Poller } from "./poll";
import type { ManagementFlowStep, ManagementState } from "./types";

/**
 * What the flows of a management controller share: one object, made once per controller, that
 * every flow module reads and writes through.
 *
 * The fields under "state" change while a flow runs, so a flow reads them through the context at
 * the moment it needs them (`ctx.flow`, `ctx.flowGeneration`, `ctx.me`), and never keeps a copy
 * across an `await`. What a controller is made with, and the operations below, never change: those
 * may be taken off the context once.
 */
export type FlowContext = ManagementData & {
	// ── what the controller was made with ──
	readonly runtimes: WalletRuntimes;
	/** The runtime of the first served chain: the session, the injection and the sign-in live here. */
	readonly runtime: WalletRuntime;
	readonly api: WalletManagementApi;
	readonly deposit: typeof depositPasskeyIntoPendingAddition;
	readonly config: Pick<WalletConfig, "walletApiUrl" | "branding">;
	readonly pollIntervalMs: number;
	readonly walletOrigin: string | undefined;
	/** Reads the owner set again (the controller's `load`). */
	readonly load: () => Promise<void>;

	// ── state: read it through the context, at the time of use ──
	/** The state last emitted. */
	state: ManagementState;
	/**
	 * Guards a flow's async continuations: a preflight, slot open or passkey deposit that
	 * resolves after the user dismissed the flow (or started another) must not resurrect it.
	 * Every flow start takes a new generation; dismissing bumps it.
	 */
	flowGeneration: number;
	/** True once the active flow changed the wallet — dismissing it reloads the set. */
	flowDirty: boolean;
	/** The removal ended this session — resolved into signed-out when the flow is dismissed. */
	pendingEndedSession: boolean;
	/** The open pending-addition slot, declined if the flow is abandoned before it settles. */
	activeSlot: { id: string; settled: boolean } | null;

	// ── operations ──
	readonly listeners: Set<(state: ManagementState) => void>;
	/** The one poll timer, shared by every flow. */
	readonly poller: Poller;
	/** Computes the state again and tells every listener. */
	readonly notify: () => void;
	/** Makes `next` the current step, with `dismiss` on it, and tells every listener. */
	readonly setFlow: (next: ManagementFlowStep | null) => void;
	/** `setFlow`, unless the flow of `generation` was dismissed or replaced since. */
	readonly setFlowIf: (
		generation: number,
		next: ManagementFlowStep | null,
	) => void;
	readonly stopPolling: () => void;
	readonly resetToSignedOut: () => void;
	readonly endRefusedSession: () => void;
	readonly clearAccounts: () => Promise<void>;
};

export const log = (label: string, data?: unknown): void =>
	console.log(`[giano-wallet-kit:manage] ${label}`, data ?? "");

/** True for a flow that works without a session, so the end of one must not interrupt it. */
function flowNeedsNoSession(flow: ManagementFlowStep): boolean {
	// A new device claiming a code, and a member joining from an invite link.
	return flow.type === "claim" || flow.type === "join";
}

export function createFlowContext(made: {
	runtimes: WalletRuntimes;
	runtime: WalletRuntime;
	api: WalletManagementApi;
	deposit: typeof depositPasskeyIntoPendingAddition;
	config: Pick<WalletConfig, "walletApiUrl" | "branding">;
	pollIntervalMs: number;
	walletOrigin: string | undefined;
	load: () => Promise<void>;
}): FlowContext {
	const { runtimes, runtime, api } = made;
	const data: ManagementData = {
		me: null,
		credentials: [],
		invites: [],
		invitesKnown: false,
		chainSets: [],
		signedOut: !runtime.injection.getSessionToken(),
		loadedOnce: false,
		loading: false,
		unsaved: [],
		unsavedUnknown: false,
		unsavedNames: new Map<string, string>(),
		busy: false,
		error: null,
		errorCode: undefined,
		notice: null,
		flow: null,
	};
	const poller = createPoller();
	const listeners = new Set<(state: ManagementState) => void>();
	const stopPolling = poller.stop;
	// The same object as `data`: the state is computed from the context itself, never from a copy.
	const ctx: FlowContext = Object.assign(data, {
		...made,
		state: computeState(data),
		flowGeneration: 0,
		flowDirty: false,
		pendingEndedSession: false,
		activeSlot: null,
		listeners,
		poller,
		notify,
		setFlow,
		setFlowIf,
		stopPolling,
		resetToSignedOut,
		endRefusedSession,
		clearAccounts,
	});

	function notify() {
		ctx.state = computeState(ctx);
		listeners.forEach((listener) => {
			listener(ctx.state);
		});
	}

	function setFlow(next: ManagementFlowStep | null) {
		// The one place a step gets its way out, so no step can be without it.
		ctx.flow = next && { ...next, dismiss: dismissFlow };
		notify();
	}

	function setFlowIf(generation: number, next: ManagementFlowStep | null) {
		if (generation === ctx.flowGeneration) setFlow(next);
	}

	function resetToSignedOut() {
		ctx.me = null;
		ctx.signedOut = true;
		ctx.credentials = [];
		ctx.invites = [];
		ctx.invitesKnown = false;
		ctx.chainSets = [];
		ctx.loadedOnce = false;
	}

	/**
	 * What follows wallet-api's refusal of the session, however it was learned: the controller's watcher,
	 * or a pre-flight that met it while nobody listened.
	 */
	function endRefusedSession() {
		void clearAccounts();
		// A flow that needs no session survives the end of one: a new device claiming a code
		// (opened from a pairing link on a device whose stored session had expired) keeps its
		// code, which the link no longer carries.
		const keep = ctx.flow !== null && flowNeedsNoSession(ctx.flow);
		if (!keep) {
			ctx.flowGeneration++;
			stopPolling();
			ctx.activeSlot = null;
			ctx.flow = null;
		}
		ctx.flowDirty = false;
		ctx.pendingEndedSession = false;
		resetToSignedOut();
		ctx.error = null;
		ctx.errorCode = undefined;
		ctx.notice = "session-ended";
		notify();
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

	/**
	 * Every step's `dismiss`: leaves the current flow, whichever step it is on. An abandoned slot is
	 * declined, the set is read again when the flow changed it, and a removal that ended the
	 * session ends in signed-out.
	 */
	function dismissFlow() {
		ctx.flowGeneration++; // invalidate any in-flight continuation of the dismissed flow
		stopPolling();
		if (ctx.activeSlot && !ctx.activeSlot.settled) {
			// An abandoned slot is declined so it cannot be consumed later; a cancel, not a
			// refused fingerprint, so it raises no WM-52 alert.
			void api
				.declinePendingAddition(ctx.activeSlot.id, "cancelled")
				.catch(() => undefined);
		}
		ctx.activeSlot = null;
		ctx.flow = null;
		if (ctx.pendingEndedSession) {
			ctx.pendingEndedSession = false;
			ctx.flowDirty = false;
			resetToSignedOut();
			notify();
			return;
		}
		const reload = ctx.flowDirty;
		ctx.flowDirty = false;
		notify();
		if (reload) void ctx.load();
	}

	return ctx;
}
