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
 *
 * This file is the composition root: it makes the context the flows share (`flow-context`), wires
 * one module per flow (`flows/`), and keeps what belongs to no flow: loading the set, the session
 * (sign-in, sign-out, wallet-api's refusal), and the controller's public object. The types are in
 * `types`, and the pure join of chain and registry into owner rows in `owner-rows`.
 */

import {
	createWalletManagementApi,
	depositPasskeyIntoPendingAddition,
	isSessionEndedError,
	type OwnerSet,
	ownerSetsDiverge,
	readOwnerSet,
} from "@appliedblockchain/giano-wallet-core";
import { errorInfo, failureCode } from "../failure-code";
import { createFlowContext, log } from "./flow-context";
import { createAddFlow } from "./flows/add";
import { createAddressFlow } from "./flows/address";
import { createClaimFlow } from "./flows/claim";
import { createInviteApproveFlow } from "./flows/invite-approve";
import { createJoinFlow } from "./flows/join";
import { createRemoveFlow } from "./flows/remove";
import { createRepairFlow } from "./flows/repair";
import { createSharedSteps } from "./flows/shared";
import type { ChainOwnerSet, Me } from "./owner-rows";
import type {
	CreateManagementControllerOptions,
	ManagementController,
} from "./types";
import { createUnsavedPasskeys } from "./unsaved";

export {
	type AddressInputError,
	CLAIM_EXPIRED_GRACE_MS,
	type CreateManagementControllerOptions,
	FINAL_JOIN_CODES,
	INVITE_APPROVAL_WARNING,
	INVITE_APPROVAL_WARNING_NO_FINGERPRINT,
	type ManagementChainStatus,
	type ManagementController,
	type ManagementFlow,
	type ManagementNotice,
	type ManagementState,
	type OwnerRow,
	type PendingInviteRow,
	type RepairResult,
	type SponsorshipRefusal,
} from "./types";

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

	const ctx = createFlowContext({
		runtimes,
		runtime,
		api,
		deposit,
		config,
		pollIntervalMs,
		walletOrigin,
		load: () => load(),
	});
	const {
		listeners,
		notify,
		stopPolling,
		resetToSignedOut,
		endRefusedSession,
		clearAccounts,
		dismissFlow,
	} = ctx;

	const shared = createSharedSteps(ctx);
	const { startAdd } = createAddFlow(ctx, shared);
	const { startAddAddress } = createAddressFlow(ctx, shared);
	const { startRepairOwners } = createRepairFlow(ctx, shared);
	const { startRemove } = createRemoveFlow(ctx, shared);
	const { startClaimOnThisDevice } = createClaimFlow(ctx, shared);
	const { refreshedInvites, createInvite, startApproveInvite, cancelInvite } =
		createInviteApproveFlow(ctx, shared);
	const { joinFromInvite } = createJoinFlow(ctx, shared);
	const { loadUnsaved, saveUnsaved } = createUnsavedPasskeys(ctx);

	/** Counts loads, so only the latest one clears `loading` when it ends. */
	let loadGeneration = 0;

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

	async function load(): Promise<void> {
		if (!runtime.injection.getSessionToken()) {
			resetToSignedOut();
			notify();
			return;
		}
		const generation = ++loadGeneration;
		let invitesRead = false;
		ctx.loading = true;
		ctx.error = null;
		ctx.errorCode = undefined;
		notify();
		try {
			const current = (await api.me()) as Me;
			ctx.me = current;
			ctx.signedOut = false;
			ctx.notice = null;
			ctx.credentials = await api.listCredentials();
			// Best effort: an invite list that fails to load must not hide the owners, nor empty the
			// list shown before.
			if (current.tenant?.memberInvites.enabled) {
				ctx.invites = await refreshedInvites();
			} else {
				ctx.invites = [];
				ctx.invitesKnown = true;
			}
			invitesRead = true;
			ctx.chainSets = await Promise.all(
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
							error: errorInfo(err).message,
						};
					}
				}),
			);
			await loadUnsaved();
			ctx.loadedOnce = true;
			log(
				"owner sets loaded",
				ctx.chainSets.map((row) => ({
					chainId: row.chainId,
					deployed: row.set?.deployed,
					owners: row.set?.owners.length,
					error: row.error,
				})),
			);
			const readable = ctx.chainSets.filter(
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
			const { message, status, code } = errorInfo(err);
			// Only wallet-api's refusal of the session signs the user out, not any message that
			// happens to mention a session. A sign-in that replaced the session while this load
			// was in flight is not a refusal: the new session's own load fills the view.
			if (code === "session-replaced") {
				log("load superseded by a new session", message);
			} else if (status === 401 || isSessionEndedError(err)) {
				resetToSignedOut();
			} else {
				ctx.error = message;
				ctx.errorCode = failureCode(err);
				// The invites shown are from an earlier load, unless this one got as far as reading them.
				if (!invitesRead && generation === loadGeneration)
					ctx.invitesKnown = false;
				log("load failed", { code: ctx.errorCode, message });
			}
		} finally {
			if (generation === loadGeneration) ctx.loading = false;
			notify();
		}
	}

	async function withBusy(action: () => Promise<void>): Promise<void> {
		await attempt(action);
	}

	/** Runs an action with the busy flag; resolves true when it succeeded. */
	async function attempt(action: () => Promise<void>): Promise<boolean> {
		ctx.busy = true;
		ctx.error = null;
		ctx.errorCode = undefined;
		notify();
		try {
			await action();
			return true;
		} catch (err) {
			// a refused session already moved the user to sign-in with its own notice
			if (!isSessionEndedError(err)) {
				ctx.error = errorInfo(err).message;
				ctx.errorCode = failureCode(err);
				log("action failed", { code: ctx.errorCode, message: ctx.error });
			}
			return false;
		} finally {
			ctx.busy = false;
			notify();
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

	return {
		get state() {
			return ctx.state;
		},
		get flow() {
			return ctx.flow;
		},
		subscribe(listener) {
			watchSession();
			listeners.add(listener);
			listener(ctx.state);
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
				ctx.notice = null;
			}),

		logoutAll: () =>
			withBusy(async () => {
				ctx.notice = null;
				const confirmed = await runtime.injection.logoutAll();
				await clearAccounts();
				resetToSignedOut();
				// A session wallet-api had already ended was refused, not unreachable: "Your session
				// ended" stays, rather than "try again once you're back online".
				if (ctx.notice !== "session-ended")
					ctx.notice = confirmed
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
