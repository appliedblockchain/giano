import {
	encodeAddOwnerPublicKey,
	ownerFingerprint,
	type PasskeyAddedFrom,
	publicKeyOwnerBytes,
} from "@appliedblockchain/giano-wallet-core";
import type { Hex } from "viem";
import { errorInfo, failureCode } from "../../failure-code";
import { pairingUrl } from "../../pairing";
import { passkeyName } from "../../passkey-name";
import { applyOwnerChange } from "../apply-owner-change";
import { type FlowContext, log } from "../flow-context";
import { preflightManagementOnAnyChain } from "../preflight";
import { KIT_MESSAGE_CODE } from "../types";
import type { SharedSteps } from "./shared";
/** Adding a passkey, on this device or from a second one (WM-14, WM-18…WM-23). */
export function createAddFlow(
	ctx: FlowContext,
	shared: SharedSteps,
): { startAdd: (mode: "this-device" | "second-device") => void } {
	const {
		runtimes,
		api,
		deposit,
		config,
		pollIntervalMs,
		walletOrigin,
		poller,
		unsavedNames,
		setFlow,
		setFlowIf,
		stopPolling,
	} = ctx;
	const {
		newPasskeyUserId,
		passPreflight,
		progressTo,
		bindAdded,
		doneWithSave,
	} = shared;

	/** The link the new device opens, or null when there is no origin to point it at. */
	function pairingLink(claimCode: string): string | null {
		const origin = walletOrigin ?? globalThis.location.origin;
		return !origin || origin === "null" ? null : pairingUrl(origin, claimCode);
	}

	function startAdd(mode: "this-device" | "second-device") {
		if (!ctx.me || ctx.flow) return;
		const wallet = ctx.me.walletAddress;
		const generation = ++ctx.flowGeneration;
		setFlow({ type: "add", step: "preparing" });
		void (async () => {
			try {
				// Refusal BEFORE any passkey ceremony (WM-68, WK-13). Refused only when every chain
				// refuses: one chain's refusal says nothing of the others.
				const preflight = await preflightManagementOnAnyChain({
					runtimes,
					walletAddress: wallet,
				});
				if (!passPreflight(generation, preflight, "add", `add(${mode})`))
					return;
				const slot = await api.openPendingAddition();
				if (generation !== ctx.flowGeneration) {
					// Dismissed while opening: the slot must not stay claimable. A cancel, not a
					// refused fingerprint, so it raises no WM-52 alert.
					void api
						.declinePendingAddition(slot.id, "cancelled")
						.catch(() => undefined);
					return;
				}
				ctx.activeSlot = { id: slot.id, settled: false };
				if (mode === "this-device") {
					// WM-14: the same pending-addition machinery as the cross-device flow with the
					// handoff collapsed — this device opens the slot, creates the credential and
					// deposits it itself.
					const userId = await newPasskeyUserId();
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
						// The new device opens the wallet origin: the configured one, else this page's, as
						// this controller runs there. None on an opaque origin ("null"): typing the code
						// still works.
						pairingUrl: pairingLink(slot.claimCode),
						expiresAt: slot.expiresAt,
					});
					startPolling(generation, slot.id);
				}
			} catch (err) {
				setFlowIf(generation, {
					type: "add",
					step: "error",
					message: errorInfo(err).message,
					code: failureCode(err),
				});
				log(`add(${mode}): failed`, {
					code: failureCode(err),
					message: errorInfo(err).message,
				});
			}
		})();
	}

	// Poll the slot while the code is on screen (D8 phase 5): both devices are present and
	// awake at the same time by design.
	function startPolling(generation: number, slotId: string) {
		stopPolling();
		poller.start({
			intervalMs: pollIntervalMs,
			tick: () =>
				void (async () => {
					try {
						const slot = await api.getPendingAddition(slotId);
						if (generation !== ctx.flowGeneration) return stopPolling();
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
							ctx.activeSlot = null;
							setFlowIf(generation, { type: "add", step: "expired" }); // WM-23: distinct from a network failure
						} else if (
							slot.status === "declined" ||
							slot.status === "consumed"
						) {
							// Settled elsewhere (another tab, or a retry): nothing more can arrive.
							stopPolling();
							ctx.activeSlot = null;
							setFlowIf(generation, {
								type: "add",
								step: "error",
								code: KIT_MESSAGE_CODE,
								message:
									slot.status === "declined"
										? "This pending addition was declined. Start again for a new code."
										: "This pending addition was already used. Start again for a new code.",
							});
						}
					} catch (err) {
						if (errorInfo(err).code === "pending-expired") {
							stopPolling();
							ctx.activeSlot = null;
							setFlowIf(generation, { type: "add", step: "expired" });
						}
					}
				})(),
		});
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
		if (!ctx.me || generation !== ctx.flowGeneration) return;
		setFlow({ type: "add", step: "applying", chains: [] });
		const outcome = await applyOwnerChange({
			runtimes,
			walletAddress: ctx.me.walletAddress,
			label: "add-owner",
			buildData: async () => encodeAddOwnerPublicKey(publicKey.x, publicKey.y),
			onProgress: progressTo(generation, "add"),
		});
		let saved = true;
		if (outcome.appliedChainIds.length > 0) {
			ctx.flowDirty = true;
			ctx.activeSlot = { id: slotId, settled: true };
			saved = await bindAdded(slotId, outcome.appliedChainIds, nameOf);
			// Kept for a save from the owner list, should the user leave this screen unsaved.
			const typed = nameOf().trim();
			if (!saved && typed) unsavedNames.set(slotId, typed);
		}
		doneWithSave(generation, "add", outcome, slotId, nameOf, saved);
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
		ctx.activeSlot = null;
		if (reason === "fingerprint-mismatch") {
			log("add: fingerprint declined — nothing added");
			setFlowIf(generation, { type: "add", step: "declined" });
		} else {
			setFlowIf(generation, null);
		}
	}

	return { startAdd };
}
