import {
	encodeAddOwnerAddress,
	encodeAddOwnerPublicKey,
	type RegistryCredential,
	readOwnerSet,
} from "@appliedblockchain/giano-wallet-core";
import type { Hex } from "viem";
import { errorInfo } from "../../failure-code";
import { applyOwnerChange, OwnerChangeStopError } from "../apply-owner-change";
import { type FlowContext, log } from "../flow-context";
import { ownerKey, passkeyOwnerKey, sameOwner } from "../owner-key";
import { preflightManagementOnAnyChain } from "../preflight";
import { REPAIR_NOTICE, type RepairPlan } from "../repair";
import type { RepairResult, SponsorshipRefusal } from "../types";
import type { SharedSteps } from "./shared";
/** Repair: adding owners on the networks where they are missing (QA-1 bug 5). Never removes one. */
export function createRepairFlow(
	ctx: FlowContext,
	shared: SharedSteps,
): { startRepairOwners: () => void } {
	const { runtimes, api, setFlow, setFlowIf } = ctx;
	const { passPreflight, progressTo } = shared;

	function startRepairOwners() {
		if (!ctx.me || ctx.flow) return;
		const plan = ctx.state.repair;
		if (!plan || plan.steps.length === 0) return;
		const wallet = ctx.me.walletAddress;
		const generation = ++ctx.flowGeneration;
		setFlow({ type: "repair", step: "preparing" });
		void (async () => {
			// The same pre-flight as every owner change, before any passkey prompt (WM-68).
			const preflight = await preflightManagementOnAnyChain({
				runtimes,
				walletAddress: wallet,
			});
			if (!passPreflight(generation, preflight, "repair", "repair")) return;
			toRepairConfirm(generation, plan);
		})();
	}

	function toRepairConfirm(generation: number, plan: RepairPlan) {
		let acknowledged = false;
		const emit = () =>
			setFlowIf(generation, {
				type: "repair",
				step: "confirm",
				plan,
				notice: REPAIR_NOTICE,
				acknowledged,
				acknowledge: (value: boolean) => {
					acknowledged = value;
					emit();
				},
				// Gated like the address flow's: a view cannot skip the notice by not rendering it.
				approve: () => {
					if (!acknowledged) return;
					if (ctx.flow?.type !== "repair" || ctx.flow.step !== "confirm")
						return;
					void approveRepair(generation, plan);
				},
			});
		emit();
	}

	/**
	 * Throws when the registry now shows the passkey with these owner bytes as removed, or cannot
	 * be read. The repair calls it right before each addition; the error fails that network.
	 */
	async function assertPasskeyNotRemoved(ownerBytes: Hex) {
		let rows: RegistryCredential[];
		try {
			rows = await api.listCredentials();
		} catch {
			throw new OwnerChangeStopError(
				"the account's list of passkeys could not be checked, so this passkey was not added",
			);
		}
		const wanted = ownerKey(ownerBytes);
		const row = rows.find(
			(credential) =>
				passkeyOwnerKey(credential.publicKeyX, credential.publicKeyY) ===
				wanted,
		);
		if (row?.removedAt)
			throw new OwnerChangeStopError(
				"this passkey was removed from the account after the plan was shown, so it is not added back",
			);
	}

	async function approveRepair(generation: number, plan: RepairPlan) {
		if (!ctx.me || generation !== ctx.flowGeneration) return;
		const wallet = ctx.me.walletAddress;
		const results: RepairResult[] = [];
		let refusal: SponsorshipRefusal | undefined;
		let stopped = false;
		for (const [index, step] of plan.steps.entries()) {
			if (generation !== ctx.flowGeneration) return;
			if (stopped) {
				results.push({
					owner: step.owner,
					addOn: step.addOn,
					attempted: false,
					ok: false,
					chains: [],
					appliedChainIds: [],
				});
				continue;
			}
			const planned = new Set(step.addOn.map((chain) => chain.chainId));
			setFlow({
				type: "repair",
				step: "applying",
				index,
				total: plan.steps.length,
				owner: step.owner,
				chains: [],
				results: [...results],
			});
			const outcome = await applyOwnerChange({
				runtimes,
				walletAddress: wallet,
				label: "repair-owner",
				chainIds: [...planned],
				buildData: async (chainRuntime) => {
					// Only the networks the user confirmed, and only where the owner is still missing,
					// read from THIS chain now: a network that lists it since is skipped (AlreadyOwner).
					if (!planned.has(chainRuntime.chainId)) return null;
					const set = await readOwnerSet(chainRuntime.publicClient, wallet);
					const listed = set.owners.some((owner) =>
						sameOwner(owner.ownerBytes, step.owner.ownerBytes),
					);
					if (listed) return null;
					// The plan's registry state is from the last load. Another device may have removed
					// this passkey while the plan was on screen, so the registry is read again right
					// before signing: a removed passkey is never added back, and a registry that
					// cannot be read adds nothing.
					if (step.owner.kind === "passkey")
						await assertPasskeyNotRemoved(step.owner.ownerBytes);
					if (step.owner.kind === "passkey" && step.owner.publicKey)
						return encodeAddOwnerPublicKey(
							step.owner.publicKey.x,
							step.owner.publicKey.y,
						);
					if (step.owner.kind === "address" && step.owner.address)
						return encodeAddOwnerAddress(step.owner.address);
					throw new OwnerChangeStopError(
						"this owner's encoding is not supported, so it was not added",
					);
				},
				onProgress: progressTo(generation, "repair"),
			});
			if (outcome.refusal && !refusal) refusal = outcome.refusal;
			const ok = outcome.progress.every(
				(row) => row.state === "confirmed" || row.state === "skipped",
			);
			results.push({
				owner: step.owner,
				addOn: step.addOn,
				attempted: true,
				ok,
				chains: outcome.progress,
				appliedChainIds: outcome.appliedChainIds,
			});
			if (outcome.appliedChainIds.length > 0) {
				ctx.flowDirty = true;
				// The registry's rows are not per network, so there is nothing to bind: the audit trail
				// records the addition and who authorised it (WM-50).
				await api
					.recordOwnerEvent({
						action: "owner-added",
						ownerKind: step.owner.kind,
						owner:
							step.owner.kind === "address" && step.owner.address
								? step.owner.address
								: step.owner.ownerBytes,
						chainIds: outcome.appliedChainIds,
						detail: "repair: added on networks where it was missing",
					})
					.catch((err) =>
						log("repair: audit write failed", errorInfo(err).message),
					);
			}
			// A failed network (a dismissed passkey prompt, a revert) stops the run: the next owner
			// would only ask for another prompt the user may not want. A refusal costs no prompt.
			if (outcome.progress.some((row) => row.state === "failed"))
				stopped = true;
		}
		setFlowIf(generation, {
			type: "repair",
			step: "done",
			ok: results.every((result) => result.ok),
			results,
			chains: results.flatMap((result) => result.chains),
			appliedChainIds: [
				...new Set(results.flatMap((result) => result.appliedChainIds)),
			],
			refusal,
		});
	}

	return { startRepairOwners };
}
