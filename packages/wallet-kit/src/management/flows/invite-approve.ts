import {
	encodeAddOwnerPublicKey,
	isSessionEndedError,
	type MemberInvite,
	ownerFingerprint,
	publicKeyOwnerBytes,
} from "@appliedblockchain/giano-wallet-core";
import type { Hex } from "viem";
import { errorInfo } from "../../failure-code";
import { inviteUrl } from "../../invites";
import { applyOwnerChange } from "../apply-owner-change";
import { type FlowContext, log } from "../flow-context";
import type { Me } from "../owner-rows";
import { preflightManagementOnAnyChain } from "../preflight";
import {
	INVITE_APPROVAL_WARNING,
	INVITE_APPROVAL_WARNING_NO_FINGERPRINT,
	KIT_MESSAGE_CODE,
	type PendingInviteRow,
} from "../types";
import type { SharedSteps } from "./shared";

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
		ownerBytes: invite.publicKey
			? publicKeyOwnerBytes(invite.publicKey.x, invite.publicKey.y)
			: null,
		addedFrom: invite.addedFrom ?? null,
		provider: invite.provider,
	};
}

/** Member invites, the admin's side: listing, opening, reviewing, approving and declining (openspec member-invites). */
export function createInviteApproveFlow(
	ctx: FlowContext,
	shared: SharedSteps,
): {
	refreshedInvites: () => Promise<PendingInviteRow[]>;
	createInvite: (
		label: string,
	) => Promise<{ inviteUrl: string; expiresAt: string }>;
	startApproveInvite: (id: string) => void;
	cancelInvite: (id: string) => Promise<boolean>;
} {
	const {
		runtimes,
		api,
		walletOrigin,
		notify,
		setFlow,
		setFlowIf,
		endRefusedSession,
	} = ctx;
	const { passPreflight, progressTo, bindAdded, doneWithSave } = shared;

	/** The invite list from wallet-api, or the one shown before when it cannot be read. */
	async function refreshedInvites(): Promise<PendingInviteRow[]> {
		try {
			const rows = (await api.listInvites()).map(inviteRow);
			ctx.invitesKnown = true;
			return rows;
		} catch (err) {
			if (isSessionEndedError(err)) throw err;
			ctx.invitesKnown = false;
			log("invites could not be listed", errorInfo(err).message);
			return ctx.invites;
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
		ctx.invites = await refreshedInvites();
		notify();
		return {
			inviteUrl: inviteUrl(origin, created.inviteToken),
			expiresAt: created.expiresAt,
		};
	}

	function startApproveInvite(id: string) {
		if (!ctx.me || ctx.flow) return;
		const invite = ctx.invites.find((row) => row.id === id);
		if (invite?.status !== "filled" || !invite.publicKey || !invite.fingerprint)
			return;
		void openInviteReview(
			++ctx.flowGeneration,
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
		if (generation !== ctx.flowGeneration) return;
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
				if (generation !== ctx.flowGeneration) return;
				if (ctx.flow?.type !== "invite" || ctx.flow.step !== "confirm") return;
				const declining = ++ctx.flowGeneration;
				setFlow({ type: "invite", step: "preparing" });
				void declineInvite(declining, invite.id);
			},
		});
	}

	async function approveInvite(
		generation: number,
		invite: PendingInviteRow,
		publicKey: { x: Hex; y: Hex },
	) {
		if (!ctx.me || generation !== ctx.flowGeneration) return;
		// One approval per screen: the first press moves past the buttons, so a second does nothing.
		if (ctx.flow?.type !== "invite" || ctx.flow.step !== "confirm") return;
		const { fingerprint, fingerprintCheck } = ctx.flow;
		setFlow({ type: "invite", step: "preparing" });
		const wallet = ctx.me.walletAddress;
		// The same owner addition as the add flows: refused only when every chain refuses.
		const preflight = await preflightManagementOnAnyChain({
			runtimes,
			walletAddress: wallet,
		});
		if (!passPreflight(generation, preflight, "invite")) return;
		// The list may be old: read the invite again, and sign only for the key on screen, still
		// waiting. Cancelled, declined or expired since, it is never written on-chain.
		const changed = await inviteChangedSince(invite, publicKey);
		if (generation !== ctx.flowGeneration) return;
		if (changed === "session-ended") {
			endRefusedSession();
			return;
		}
		if (changed) {
			ctx.flowDirty = true;
			setFlowIf(generation, {
				type: "invite",
				step: "error",
				code: KIT_MESSAGE_CODE,
				message: changed,
			});
			return;
		}
		// The review may have been open for long. Approved with no fingerprint on screen, the setting is
		// read again: a check turned on since takes the admin back to the review, now with the fingerprint.
		if (!fingerprintCheck) {
			const setting = await fingerprintCheckNow();
			if (generation !== ctx.flowGeneration) return;
			if (setting === "session-ended") {
				endRefusedSession();
				return;
			}
			if (setting === "unknown") {
				setFlowIf(generation, {
					type: "invite",
					step: "error",
					code: KIT_MESSAGE_CODE,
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
				confirmInvite(
					++ctx.flowGeneration,
					invite,
					publicKey,
					fingerprint,
					true,
				);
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
			onProgress: progressTo(generation, "invite"),
		});
		let saved = true;
		if (outcome.appliedChainIds.length > 0) {
			ctx.flowDirty = true;
			// The label names the passkey (wallet-api's default for an invite).
			saved = await bindAdded(invite.id, outcome.appliedChainIds, () => "");
		}
		doneWithSave(generation, "invite", outcome, invite.id, () => "", saved);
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
			const { code } = errorInfo(err);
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
			if (ctx.me) ctx.me = { ...ctx.me, tenant };
			return tenant?.memberInvites.fingerprintCheck === false ? "off" : "on";
		} catch (err) {
			if (isSessionEndedError(err)) return "session-ended";
			log("invite: the settings could not be read", errorInfo(err).message);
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
			log("invite: decline failed", errorInfo(err).message);
			ctx.flowDirty = true;
			setFlowIf(generation, {
				type: "invite",
				step: "error",
				code: KIT_MESSAGE_CODE,
				message:
					"The invite could not be declined, so it can still be approved. Try again.",
			});
			return;
		}
		log("invite: declined — nothing added", { id });
		ctx.flowDirty = true;
		setFlowIf(generation, { type: "invite", step: "declined" });
	}

	async function cancelInvite(id: string): Promise<boolean> {
		const ok = await api
			.declinePendingAddition(id, "cancelled")
			.then(() => true)
			.catch(() => false);
		ctx.invites = await refreshedInvites().catch(() => ctx.invites);
		notify();
		return ok;
	}

	return { refreshedInvites, createInvite, startApproveInvite, cancelInvite };
}
