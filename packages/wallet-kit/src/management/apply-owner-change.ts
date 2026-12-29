import type { Address, Hex } from "viem";
import { failureCode, SPONSORSHIP_UNAVAILABLE } from "../failure-code";
import type {
	SponsorshipPreflight,
	WalletRuntime,
	WalletRuntimes,
} from "../runtimes";

/**
 * Applies one owner change to every served chain, as ordinary consented UserOperations
 * (WM D4): a self-call, sponsored under the platform wallet-management rule, relayed and
 * audited like any other transaction.
 *
 * Chain-bound, one operation per chain (WM-42). The chain-independent single-signature
 * path (WM-41) is NOT used: the deployment's sponsorship authorisations are EIP-712
 * chain-bound and the relay only admits decodable execute/executeBatch calls, so a
 * replayable `executeWithoutChainIdValidation` operation could neither be sponsored nor
 * relayed today — see the wallet-management implementation report. Each chain therefore
 * takes its own passkey signature, sequentially, with per-chain progress (WM-44).
 *
 * This function is the ONE point the path is chosen at (WK-21): when the paymaster can
 * sponsor a chain-independent operation, the switch happens here — in the kit, once — and
 * in no tenant.
 *
 * A chain where the account is not yet deployed is SKIPPED with a statement (WM-46, Q2):
 * deploying every served chain to add a backup credential is real gas for chains the user
 * may never touch; the divergence stays visible in the owner list (WM-06).
 */

export type ChainStepState =
	| "waiting"
	| "checking"
	| "skipped"
	| "refused"
	| "submitted"
	| "confirmed"
	| "failed";

export type ChainProgress = {
	chainId: number;
	chainName: string;
	state: ChainStepState;
	detail?: string;
	/**
	 * Present when `detail` is, or contains, raw text from a service, a network or the browser: the
	 * service's own code, the reason of a sponsorship refusal, or the kind of failure (see
	 * {@link failureCode}). Absent when the kit wrote the whole detail for the user, so a wallet can
	 * show that text as it is.
	 */
	code?: string;
	/**
	 * Set once the operation was sent. A `failed` row with a hash and a `code` was sent, but its
	 * confirmation could not be read: it may still confirm.
	 */
	userOpHash?: string;
};

export type OwnerChangeOutcome = {
	/** True when every chain that was not skipped confirmed. */
	ok: boolean;
	/**
	 * The sponsorship refusal shown with the WM-48/WM-49 copy. A refusal refuses only its own chain:
	 * the other chains are still asked. When chains refuse for different reasons, one about the
	 * tenant's sponsorship settings wins over a paymaster that has not registered the tenant (see
	 * {@link isPaymasterTenantRefusal}), because the app's team can act on it.
	 */
	refusal?: Extract<SponsorshipPreflight, { state: "refused" }>;
	progress: ChainProgress[];
	/** The chains the change actually confirmed on. */
	appliedChainIds: number[];
};

export type ApplyOwnerChangeOptions = {
	runtimes: WalletRuntimes;
	walletAddress: Hex;
	/** For the console record (WM D10). */
	label: string;
	/**
	 * Builds the self-call data for ONE chain, immediately before submission — removal
	 * re-reads the owner's index here, because a stale index is a failed transaction
	 * (WM-29). Returning null skips the chain (e.g. the owner is not present there).
	 */
	buildData: (runtime: WalletRuntime) => Promise<Hex | null>;
	onProgress: (progress: ChainProgress[]) => void;
	/**
	 * The only chains to change; the others are skipped before anything is read or restored there.
	 * Every served chain when absent. A repair names the chains it adds an owner on, which may
	 * exclude a chain where the signing passkey is not an owner and could not restore the account.
	 */
	chainIds?: readonly number[];
};

/**
 * The tenant is not registered, or is disabled, on this chain's paymaster (wallet-api's
 * `paymaster-tenant` rule): the platform's to fix, not the app's team's.
 *
 * No sponsorship refusal stops the run. Every one of them can differ between chains: the
 * tenant's sponsorship settings (its switch, allowlist and caps) are stored per chain, and its
 * balance and deficit come from each chain's ledger. A refused chain costs the user no passkey
 * prompt, so asking the next chain is free.
 */
export const isPaymasterTenantRefusal = (
	refusal: Extract<SponsorshipPreflight, { state: "refused" }>,
): boolean =>
	refusal.ruleResults.some(
		(rule) => rule.rule === "paymaster-tenant" && !rule.passed,
	);

/**
 * Thrown by `buildData` to fail one chain with a message written for the user: its progress row
 * carries no `code`.
 */
export class OwnerChangeStopError extends Error {
	override name = "OwnerChangeStopError";
}

const log = (label: string, data: unknown) =>
	console.log(`[giano-wallet-kit:manage] ${label}`, data);

/**
 * Makes sure the provider holds the account of `walletAddress`, restoring it from the persisted
 * session when needed — no passkey prompt. A cached account of another wallet (left over from before
 * a sign-in that named a different wallet) is dropped first, never used: an owner change signed from
 * it would send the wallet's self-call from the wrong account.
 */
export async function ensureAccount(
	runtime: WalletRuntime,
	walletAddress: Address,
): Promise<boolean> {
	const holds = () =>
		runtime.provider.getSmartAccount()?.address.toLowerCase() ===
		walletAddress.toLowerCase();
	if (holds()) return true;
	if (runtime.provider.getSmartAccount()) await clearAccount(runtime);
	await runtime.provider
		.request({ method: "giano_restoreAccount", params: [] })
		.catch(() => undefined);
	return holds();
}

/** Drops the provider's in-memory account, with no event (see giano_clearAccount). */
export async function clearAccount(runtime: WalletRuntime): Promise<void> {
	await runtime.provider
		.request({ method: "giano_clearAccount", params: [] } as never)
		.catch(() => undefined);
}

export async function applyOwnerChange(
	options: ApplyOwnerChangeOptions,
): Promise<OwnerChangeOutcome> {
	const { runtimes, walletAddress, label, buildData, onProgress } = options;
	const only = options.chainIds ? new Set(options.chainIds) : null;

	const progress: ChainProgress[] = runtimes.servedChainIds.map((chainId) => ({
		chainId,
		chainName: runtimes.descriptorFor(chainId).name,
		state: "waiting",
	}));
	const update = (chainId: number, patch: Partial<ChainProgress>) => {
		const row = progress.find((entry) => entry.chainId === chainId);
		if (!row) throw new Error(`no progress row for chain ${chainId}`);
		Object.assign(row, patch);
		onProgress([...progress.map((entry) => ({ ...entry }))]);
	};

	let refusal: OwnerChangeOutcome["refusal"];
	const appliedChainIds: number[] = [];

	for (const chainId of runtimes.servedChainIds) {
		if (only && !only.has(chainId)) {
			update(chainId, {
				state: "skipped",
				detail: "not part of this change",
			});
			continue;
		}
		const runtime = runtimes.runtimeFor(chainId);
		update(chainId, { state: "checking" });

		try {
			// WM-46/Q2: never attempted on a chain where the account is not deployed — stated,
			// not hidden. Nothing applies the change there later: an account deployed afterwards
			// starts with the owners in its factory salt, and the owner list shows the difference.
			// Checked before the account is restored: a passkey added as an owner cannot connect
			// to an account that is not deployed, so restoring first would fail the chain instead
			// of skipping it.
			const deployed = await runtime.isAccountDeployed(walletAddress);
			if (deployed === null) {
				// Unknown is not "not deployed": the change was not applied here, and the chain may
				// hold the account. It is a failure, so the change is not reported complete.
				update(chainId, {
					state: "failed",
					detail:
						"this network could not be reached — the change is not applied here",
				});
				continue;
			}
			if (!deployed) {
				update(chainId, {
					state: "skipped",
					detail:
						"the account is not deployed on this chain yet — the change is not applied here",
				});
				continue;
			}

			if (!(await ensureAccount(runtime, walletAddress))) {
				update(chainId, {
					state: "failed",
					detail: "no signed-in account for this chain",
				});
				continue;
			}

			const data = await buildData(runtime);
			if (data === null) {
				update(chainId, {
					state: "skipped",
					detail: "nothing to change on this chain",
				});
				continue;
			}

			// Pre-flight BEFORE the passkey prompt (WM-68, WK-13): a refused operation must never
			// cost the user a ceremony that could not have succeeded.
			const preflight = await runtime.checkSponsorship({
				to: walletAddress,
				data,
			});
			if (preflight.state === "refused") {
				const paymasterTenant = isPaymasterTenantRefusal(preflight);
				// The reported refusal is the one the app's team can act on: a refusal about the tenant's
				// settings replaces an earlier paymaster-tenant one, never the other way round.
				if (!refusal || (!paymasterTenant && isPaymasterTenantRefusal(refusal)))
					refusal = preflight;
				update(chainId, {
					state: "refused",
					detail: preflight.message,
					code: preflight.reason,
				});
				log(`${label}: sponsorship refused`, {
					chainId,
					reason: preflight.reason,
					message: preflight.message,
					paymasterTenant,
				});
				continue;
			}
			if (preflight.state === "session-ended") {
				// The session is gone: no chain can be changed until the user signs in again (G5).
				update(chainId, {
					state: "failed",
					detail: "your session ended — sign in again",
				});
				log(`${label}: session ended`, { chainId });
				continue;
			}
			if (preflight.state === "invalid") {
				update(chainId, {
					state: "failed",
					detail: `the change could not be encoded: ${preflight.message}`,
					code: SPONSORSHIP_UNAVAILABLE,
				});
				log(`${label}: change could not be encoded`, {
					chainId,
					message: preflight.message,
				});
				continue;
			}
			if (preflight.state === "unavailable") {
				update(chainId, {
					state: "failed",
					detail: `sponsorship temporarily unavailable: ${preflight.message}`,
					code: SPONSORSHIP_UNAVAILABLE,
				});
				log(`${label}: sponsorship unavailable`, {
					chainId,
					message: preflight.message,
				});
				continue;
			}

			const userOpHash = await runtime.provider.request({
				method: "eth_sendTransaction",
				params: [{ to: walletAddress, value: "0x0", data } as never],
			});
			update(chainId, { state: "submitted", userOpHash: userOpHash as string });
			log(`${label}: submitted`, { chainId, userOpHash });

			const receipt = (await runtime.provider.request({
				method: "giano_waitForUserOperationReceipt",
				params: [userOpHash as `0x${string}`],
			})) as { success: boolean };
			if (receipt.success) {
				appliedChainIds.push(chainId);
				update(chainId, {
					state: "confirmed",
					userOpHash: userOpHash as string,
				});
				log(`${label}: confirmed`, { chainId, userOpHash });
			} else {
				update(chainId, {
					state: "failed",
					detail: "the operation reverted on-chain",
					userOpHash: userOpHash as string,
				});
				log(`${label}: reverted`, { chainId, userOpHash });
			}
		} catch (error) {
			const message = error instanceof Error ? error.message : String(error);
			const code =
				error instanceof OwnerChangeStopError ? undefined : failureCode(error);
			update(chainId, {
				state: "failed",
				detail: message,
				...(code ? { code } : {}),
			});
			log(`${label}: failed`, { chainId, error: message, code });
		}
	}

	const ok =
		!refusal &&
		progress.every(
			(row) => row.state === "confirmed" || row.state === "skipped",
		) &&
		appliedChainIds.length > 0;
	const outcome = { ok, refusal, progress, appliedChainIds };
	// WM D10: outcomes are written to the console as well as emitted as state — an integrator
	// debugging a deployment is not dependent on a transient banner.
	log(`${label}: outcome`, {
		ok,
		appliedChainIds,
		perChain: progress.map(({ chainId, state, detail, userOpHash }) => ({
			chainId,
			state,
			detail,
			userOpHash,
		})),
	});
	return outcome;
}
