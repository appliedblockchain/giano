import { ChainType } from "@appliedblockchain/giano-wallet-core";
import { errorInfo, SPONSORSHIP_UNAVAILABLE } from "../../failure-code";
import type { WalletRuntime } from "../../runtimes";
import type { ChainProgress, OwnerChangeOutcome } from "../apply-owner-change";
import { type FlowContext, log } from "../flow-context";
import type { ManagementPreflight } from "../preflight";
import {
	KIT_MESSAGE_CODE,
	type ManagementFlowStep,
	type SponsorshipRefusal,
} from "../types";

/** The steps more than one flow takes: the pre-flight gate, the per-chain progress, the save of an added passkey. */
export type SharedSteps = {
	/** The id a new passkey is registered under: a fresh one, never the session's user. */
	newPasskeyUserId: () => ReturnType<
		WalletRuntime["injection"]["encodeUserId"]
	>;
	/** True when the change can go on; otherwise the flow already shows why, or was left. */
	passPreflight: (
		generation: number,
		preflight: ManagementPreflight,
		type: "add" | "address" | "repair" | "invite",
		label?: string,
	) => boolean;
	progressTo: (
		generation: number,
		type: "add" | "address" | "repair" | "remove" | "invite",
	) => (rows: ChainProgress[]) => void;
	bindAdded: (
		slotId: string,
		chainIds: number[],
		nameOf: () => string,
	) => Promise<boolean>;
	doneWithSave: (
		generation: number,
		type: "add" | "invite",
		outcome: OwnerChangeOutcome,
		slotId: string,
		nameOf: () => string,
		saved: boolean,
	) => void;
};

export function createSharedSteps(ctx: FlowContext): SharedSteps {
	const { api, runtime, setFlowIf, endRefusedSession } = ctx;

	/** The id a new passkey is registered under: a fresh one, never the session's user. */
	const newPasskeyUserId = () =>
		runtime.injection.encodeUserId(
			crypto.randomUUID().replace(/-/g, ""),
			runtime.factoryAddress,
			ChainType.EVM,
		);

	/**
	 * Why a change must stop before any passkey prompt, beyond a refusal: sponsorship could not be
	 * checked, this device could not load the wallet's account, or the account is deployed on no
	 * served chain (WM-46). Null when the change can go on. A session that ended is not here: it
	 * signs the user out (`endRefusedSession`).
	 */
	const preflightStop = (
		preflight: ManagementPreflight,
	): { message: string; code: string } | null =>
		preflight.state === "unavailable"
			? {
					message: `Sponsorship could not be checked right now, so nothing was sent and no passkey was used. Try again in a moment. (${preflight.message})`,
					code: SPONSORSHIP_UNAVAILABLE,
				}
			: preflight.state === "no-account"
				? {
						message:
							"This device could not load your account, so nothing was sent and no passkey was used. Sign out, sign in again, then retry.",
						code: KIT_MESSAGE_CODE,
					}
				: preflight.state === "not-deployed"
					? {
							message:
								"Your account is not deployed on any network yet, so the change could not apply anywhere. Nothing was sent and no passkey was used. Retry once the account has been deployed on a network.",
							code: KIT_MESSAGE_CODE,
						}
					: null;

	const refusedFlow = (refusal: SponsorshipRefusal): ManagementFlowStep => ({
		type: "refused",
		step: "refused",
		reason: refusal.reason,
		message: refusal.message,
		ruleResults: refusal.ruleResults,
	});

	/**
	 * What every owner change does with the pre-flight's answer, before any passkey prompt (WM-68,
	 * WK-13): true when the change can go on. Otherwise the flow was dismissed while checking, or
	 * the session ended (which signs the user out), or the flow now shows why it stopped: a refusal,
	 * or `preflightStop`'s reason as the error step of `type`. `label` names the flow in the log; a
	 * flow that gives none logs nothing.
	 */
	function passPreflight(
		generation: number,
		preflight: ManagementPreflight,
		type: "add" | "address" | "repair" | "invite",
		label?: string,
	): boolean {
		if (generation !== ctx.flowGeneration) return false; // the flow was dismissed while checking
		if (preflight.state === "session-ended") {
			endRefusedSession();
			return false;
		}
		if (preflight.state === "refused") {
			if (label) log(`${label}: sponsorship refused before consent`, preflight);
			setFlowIf(generation, refusedFlow(preflight));
			return false;
		}
		// Stopped before any passkey prompt: a ceremony now could only end in every chain
		// failing (WM-68).
		const stop = preflightStop(preflight);
		if (stop) {
			if (label) log(`${label}: stopped before consent`, preflight);
			setFlowIf(generation, { type, step: "error", ...stop });
			return false;
		}
		return true;
	}

	/** Shows an owner change's per-chain progress on the applying step of its flow (WM-44). */
	const progressTo =
		(
			generation: number,
			type: "add" | "address" | "repair" | "remove" | "invite",
		) =>
		(rows: ChainProgress[]) => {
			if (ctx.flow?.type === type && ctx.flow.step === "applying")
				setFlowIf(generation, { ...ctx.flow, chains: rows });
		};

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
			if (errorInfo(err).code === "pending-consumed") {
				log("add: the passkey was already saved by an earlier attempt", slotId);
				return true;
			}
			log(
				"add: saving the passkey failed after on-chain success — offering a retry",
				errorInfo(err).message,
			);
			return false;
		}
	}

	/**
	 * Shows the last step of a flow that added a passkey on-chain and then saved it in wallet-api
	 * (`bindAdded`): done, or not saved, with a retry of the save.
	 */
	function doneWithSave(
		generation: number,
		type: "add" | "invite",
		outcome: OwnerChangeOutcome,
		slotId: string,
		nameOf: () => string,
		saved: boolean,
	) {
		// One retry at a time: a second click while one runs is ignored, so a slow failure can
		// never replace the success screen of a retry that finished first.
		let retrying = false;
		const done = (saveFailed: boolean): ManagementFlowStep => ({
			type,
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

	return {
		newPasskeyUserId,
		passPreflight,
		progressTo,
		bindAdded,
		doneWithSave,
	};
}
