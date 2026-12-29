import type { Hex } from "viem";
import { errorInfo } from "../../failure-code";
import { isPasskeyPromptCancelled } from "../../passkey-cancelled";
import { passkeyName } from "../../passkey-name";
import {
	markJoiningPasskeyOnDevice,
	markPasskeyOnDevice,
} from "../../passkey-on-device";
import { type FlowContext, log } from "../flow-context";
import { POLL_BACKOFF } from "../poll";
import { CLAIM_EXPIRED_GRACE_MS } from "../types";
import type { SharedSteps } from "./shared";
/** The claim flow: the NEW device's half of a handoff (D8 phase 4, WM-19). It needs no session. */
export function createClaimFlow(
	ctx: FlowContext,
	shared: SharedSteps,
): { startClaimOnThisDevice: (code?: string) => void } {
	const {
		api,
		deposit,
		config,
		pollIntervalMs,
		poller,
		setFlow,
		setFlowIf,
		stopPolling,
	} = ctx;
	const { newPasskeyUserId } = shared;

	function startClaimOnThisDevice(code?: string) {
		// A click handler passed straight in hands over its event: that is no code.
		if (typeof code !== "string") code = undefined;
		if (ctx.flow) return;
		toClaimInput(++ctx.flowGeneration, code ?? "");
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
		if (generation !== ctx.flowGeneration) return;
		setFlow({ type: "claim", step: "depositing" });
		try {
			const userId = await newPasskeyUserId();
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
				: ((errorInfo(err).code as string | undefined) ?? "network");
			log("claim: failed", { code: apiCode, message: errorInfo(err).message });
			// WM-23: an expired, unknown or already-used code is refused with a machine-readable
			// reason the view keys its copy off — visibly different from a network failure.
			setFlowIf(generation, {
				type: "claim",
				step: "error",
				code: apiCode,
				message: errorInfo(err).message,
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
		if (generation !== ctx.flowGeneration) return;
		stopPolling();
		let expiredAt: number | null = null;
		const settle = (step: "approved" | "declined") => {
			stopPolling();
			log(`claim: the other device's decision: ${step}`);
			// Approved and saved: wallet-api knows this passkey, so the next connect signs in with it.
			if (step === "approved") markPasskeyOnDevice();
			setFlowIf(generation, { type: "claim", step, walletAddress });
		};
		const tick = async (next: () => void) => {
			if (generation !== ctx.flowGeneration) return;
			try {
				await api.claimPendingAddition(code);
				// Open again cannot happen once filled; treat it as still waiting.
			} catch (err) {
				if (generation !== ctx.flowGeneration) return;
				const apiCode = errorInfo(err).code;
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
			if (generation !== ctx.flowGeneration) return;
			next();
		};
		poller.start({
			intervalMs: pollIntervalMs,
			backoff: POLL_BACKOFF(pollIntervalMs),
			tick: (next) => void tick(next),
		});
	}

	return { startClaimOnThisDevice };
}
