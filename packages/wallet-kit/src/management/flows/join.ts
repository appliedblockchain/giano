import type { MemberInviteState } from "@appliedblockchain/giano-wallet-core";
import { errorInfo, failureCode } from "../../failure-code";
import {
	forgetInviteJoin,
	INVITE_JOIN_WINDOW_MS,
	inviteJoinOnDevice,
	recordInviteJoin,
} from "../../invite-joins";
import { isInviteToken } from "../../invites";
import { passkeyName } from "../../passkey-name";
import {
	markJoiningPasskeyOnDevice,
	markPasskeyOnDevice,
} from "../../passkey-on-device";
import { type FlowContext, log } from "../flow-context";
import { POLL_BACKOFF } from "../poll";
import { FINAL_JOIN_CODES } from "../types";
import type { SharedSteps } from "./shared";
/** Member invites, the member's side: joining from an invite link (openspec member-invites). It needs no session. */
export function createJoinFlow(
	ctx: FlowContext,
	shared: SharedSteps,
): { joinFromInvite: (inviteToken: string) => void } {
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

	function joinFromInvite(inviteToken: string) {
		if (ctx.flow) return;
		const generation = ++ctx.flowGeneration;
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
				if (generation !== ctx.flowGeneration) return;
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
				if (generation !== ctx.flowGeneration) return;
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
		if (generation !== ctx.flowGeneration) return;
		setFlow({ type: "join", step: "creating" });
		try {
			const userId = await newPasskeyUserId();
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
		const tick = async (next: () => void) => {
			if (generation !== ctx.flowGeneration) return stopPolling();
			let state: MemberInviteState | null = null;
			let fingerprintCheck = true;
			try {
				({ state, fingerprintCheck } = await api.readInvite(inviteToken));
			} catch (err) {
				if (generation !== ctx.flowGeneration) return stopPolling();
				const { code, status } = errorInfo(err);
				if (status === 404 || code === "invites-not-enabled") {
					stopPolling();
					joinError(generation, inviteToken, err);
					return;
				}
				return next(); // a network failure or a 429: try again, later
			}
			if (generation !== ctx.flowGeneration) return stopPolling();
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
					ctx.flow?.type === "join" &&
					ctx.flow.step === "waiting" &&
					ctx.flow.fingerprintCheck !== fingerprintCheck
				)
					setFlowIf(generation, { ...ctx.flow, fingerprintCheck });
				next();
			}
		};
		poller.start({
			intervalMs: pollIntervalMs,
			backoff: POLL_BACKOFF(pollIntervalMs),
			tick: (next) => void tick(next),
		});
	}

	function joinError(generation: number, inviteToken: string, err: unknown) {
		const code = failureCode(err);
		log("join: failed", { code, message: errorInfo(err).message });
		setFlowIf(generation, {
			type: "join",
			step: "error",
			code,
			message: errorInfo(err).message,
			...(FINAL_JOIN_CODES.has(code)
				? {}
				: {
						retry: () => {
							ctx.flow = null;
							joinFromInvite(inviteToken);
						},
					}),
		});
	}

	return { joinFromInvite };
}
