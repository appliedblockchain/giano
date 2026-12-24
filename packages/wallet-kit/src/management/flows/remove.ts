import {
	encodeRemoveOwnerAtIndex,
	readOwnerSet,
} from "@appliedblockchain/giano-wallet-core";
import { errorInfo } from "../../failure-code";
import { applyOwnerChange, OwnerChangeStopError } from "../apply-owner-change";
import { type FlowContext, log } from "../flow-context";
import { sameOwner } from "../owner-key";
import type { OwnerRow } from "../types";
import type { SharedSteps } from "./shared";
/** Removing an owner (WM-27…WM-32). */
export function createRemoveFlow(
	ctx: FlowContext,
	shared: SharedSteps,
): { startRemove: (owner: OwnerRow) => void } {
	const { runtimes, runtime, api, notify, setFlow, setFlowIf, dismissFlow } =
		ctx;
	const { progressTo } = shared;

	function startRemove(owner: OwnerRow) {
		if (!ctx.me || ctx.flow) return;
		// WK-19/WM-28: the last remaining owner is refused legibly — there is no construction
		// that reaches `removeLastOwner`, and no flow is opened for it.
		if (ctx.state.owners.length <= 1) {
			ctx.error =
				"the last remaining credential cannot be removed — that would lock the account forever; add another credential first";
			ctx.errorCode = undefined;
			console.error(
				"[giano-wallet-kit:manage] remove refused: last remaining owner (WM-28)",
			);
			notify();
			return;
		}
		const generation = ++ctx.flowGeneration;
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
		if (!ctx.me || generation !== ctx.flowGeneration) return;
		const wallet = ctx.me.walletAddress;
		setFlow({ type: "remove", step: "applying", chains: [] });
		const outcome = await applyOwnerChange({
			runtimes,
			walletAddress: wallet,
			label: "remove-owner",
			buildData: async (chainRuntime) => {
				// WM-29: the index is read from THIS chain, now — never carried over from the
				// list render or from another chain, where indices can differ.
				const set = await readOwnerSet(chainRuntime.publicClient, wallet);
				const found = set.owners.find((candidate) =>
					sameOwner(candidate.ownerBytes, owner.ownerBytes),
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
			onProgress: progressTo(generation, "remove"),
		});

		let endedSession = false;
		if (outcome.appliedChainIds.length > 0) {
			ctx.flowDirty = true;
			if (owner.credentialId) {
				try {
					// The registry verifies on-chain before believing, then stops issuing sessions
					// for the credential (WM-31) — including this one, if it was removed (WM-30).
					const marked = await api.markCredentialRemoved(owner.credentialId);
					endedSession = marked.removedCurrentSession;
				} catch (err) {
					log(
						"remove-owner: registry mark failed — the chain change stands; the registry will show the divergence",
						errorInfo(err).message,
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
						log("remove-owner: audit write failed", errorInfo(err).message),
					);
			}
		}
		if (endedSession) {
			// The server already revoked the session (WM-30) — drop the local token too.
			await runtime.injection.logout().catch(() => undefined);
			ctx.pendingEndedSession = true;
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

	return { startRemove };
}
