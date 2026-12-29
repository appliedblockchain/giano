import {
	encodeAddOwnerAddress,
	readOwnerSet,
} from "@appliedblockchain/giano-wallet-core";
import { type Address, getAddress, isAddress } from "viem";
import { errorInfo } from "../../failure-code";
import { applyOwnerChange } from "../apply-owner-change";
import { type FlowContext, log } from "../flow-context";
import { listsAddressOwner } from "../owner-key";
import { preflightManagementOnAnyChain } from "../preflight";
import type { AddressInputError } from "../types";
import type { SharedSteps } from "./shared";

/** WM-26: what an added external address is granted, stated plainly. Tenants may word their own. */
const GRANT_NOTICE =
	"This external address gains full and equal control of your account — no threshold, no limit. " +
	"It can also act directly on-chain: those transactions are not covered by the policy checks or the " +
	"audit trail that apply here, and it pays its own gas for them.";

/** Adding an externally-owned account as an owner (WM-24…WM-26). */
export function createAddressFlow(
	ctx: FlowContext,
	shared: SharedSteps,
): { startAddAddress: () => void } {
	const { runtimes, api, setFlow, setFlowIf } = ctx;
	const { passPreflight, progressTo } = shared;

	function startAddAddress() {
		if (!ctx.me || ctx.flow) return;
		const wallet = ctx.me.walletAddress;
		const generation = ++ctx.flowGeneration;
		setFlow({ type: "address", step: "preparing" });
		void (async () => {
			// Refused only when every chain refuses: one chain's refusal says nothing of the others.
			const preflight = await preflightManagementOnAnyChain({
				runtimes,
				walletAddress: wallet,
			});
			if (!passPreflight(generation, preflight, "address", "add-address"))
				return;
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
						ctx.me &&
						candidate.toLowerCase() === ctx.me.walletAddress.toLowerCase()
					) {
						inputError = "own-wallet";
						return emit();
					}
					// Refused here, not by the contract after a passkey prompt (AlreadyOwner), but only
					// when there is nothing to add: an owner on some chains only can be added again to
					// repair the others, and the chains that already list it are skipped.
					const reachable = ctx.chainSets.filter((row) => row.set?.deployed);
					if (
						reachable.length > 0 &&
						reachable.every(
							(row) => !!row.set && listsAddressOwner(row.set, candidate),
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
		if (!ctx.me || generation !== ctx.flowGeneration) return;
		// The wallet the change is for, fixed now: the owner set read below is this wallet's, never
		// the address being added.
		const wallet = ctx.me.walletAddress;
		setFlow({ type: "address", step: "applying", chains: [] });
		const outcome = await applyOwnerChange({
			runtimes,
			walletAddress: wallet,
			label: "add-address",
			buildData: async (chainRuntime) => {
				// Read from THIS chain, now: a chain that already lists the address is skipped, so a
				// repair of the other chains does not revert with AlreadyOwner here.
				const set = await readOwnerSet(chainRuntime.publicClient, wallet);
				return listsAddressOwner(set, address)
					? null
					: encodeAddOwnerAddress(address);
			},
			onProgress: progressTo(generation, "address"),
		});
		if (outcome.appliedChainIds.length > 0) {
			ctx.flowDirty = true;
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
					log("add-address: audit write failed", errorInfo(err).message),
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

	return { startAddAddress };
}
