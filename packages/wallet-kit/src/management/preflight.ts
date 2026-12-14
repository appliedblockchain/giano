import { encodeAddOwnerPublicKey } from "@appliedblockchain/giano-wallet-core";
import { pad } from "viem";
import type {
	SponsorshipPreflight,
	WalletRuntime,
	WalletRuntimes,
} from "../runtimes";
import { ensureAccount, isPaymasterTenantRefusal } from "./apply-owner-change";

/**
 * Asks the rules engine whether a wallet-management operation would be sponsored, BEFORE
 * any ceremony is started (WM-68, WK-13): a user must never be walked through a passkey
 * prompt for an operation that was already refused. The calldata is a representative
 * addOwnerPublicKey self-call, with no value.
 *
 * One representative call answers for every operation this view sends, because the rules
 * engine sponsors the same three owner functions in the same way: addOwnerPublicKey,
 * addOwnerAddress and removeOwnerAtIndex, each with no value (OWNER_MANAGEMENT_SELECTORS
 * in wallet-api's sponsorship-rules.ts). Any other self-call is refused. A new management
 * operation must be added to that list before this view sends it. Otherwise this
 * preflight reports it as sponsored, and the rules engine refuses it after the passkey
 * prompt, which WM-68 forbids.
 */
/**
 * The pre-flight's answer: the sponsorship answer, `no-account` when this device could not load the
 * wallet's account, where a retry does not help and signing in again does, or `not-deployed` when
 * the account is deployed on no served chain, where neither helps: the change applies nowhere until
 * the account is deployed (WM-46).
 */
export type ManagementPreflight =
	| Exclude<SponsorshipPreflight, { state: "invalid" }>
	| { state: "no-account" }
	| { state: "not-deployed" };

export async function preflightManagement({
	runtime,
	walletAddress,
}: {
	runtime: WalletRuntime;
	walletAddress: `0x${string}`;
}): Promise<ManagementPreflight> {
	if (!(await ensureAccount(runtime, walletAddress)))
		return { state: "no-account" };
	const zero = pad("0x00", { size: 32 });
	const result = await runtime.checkSponsorship({
		to: walletAddress,
		data: encodeAddOwnerPublicKey(zero, zero),
	});
	// The wallet builds this call itself, so it always encodes; if it ever does not, it is the
	// wallet's failure to report, not the user's request to fix.
	return result.state === "invalid"
		? { state: "unavailable", message: result.message }
		: result;
}

/**
 * {@link preflightManagement} across the served chains, for the flows that add an owner, which ask
 * once before the passkey ceremony. A refusal on one chain says nothing of the others (the tenant's
 * sponsorship settings are stored per chain, and its balance comes from each chain's ledger), so
 * the flow is refused only when every chain that could take the change refuses. `applyOwnerChange`
 * then asks each chain again before it sends.
 *
 * Only a chain where the account is deployed counts, because `applyOwnerChange` skips every other
 * chain (WM-46): an answer from one of them would start a ceremony for a change that applies
 * nowhere (WM-68). A chain whose deployment cannot be read counts as `unavailable`, as
 * `applyOwnerChange` fails it.
 *
 * The answers are ranked: `session-ended` from any chain first (the session is shared, so nothing
 * can be sent anywhere); then a go-ahead (`sponsored`, or `not-applicable`, where the user pays);
 * then a refusal, the answer the user can act on, over `unavailable` and `no-account` from the
 * other chains; then `unavailable`; then `no-account`; then `not-deployed`, the answer when the
 * account is deployed on no served chain. When every counted chain refuses, the reported refusal is one about
 * the tenant's settings over one about a paymaster that has not registered the tenant, as
 * `applyOwnerChange` reports it.
 */
export async function preflightManagementOnAnyChain({
	runtimes,
	walletAddress,
}: {
	runtimes: WalletRuntimes;
	walletAddress: `0x${string}`;
}): Promise<ManagementPreflight> {
	let notApplicable: ManagementPreflight | undefined;
	let refusal: Extract<SponsorshipPreflight, { state: "refused" }> | undefined;
	let unavailable: ManagementPreflight | undefined;
	let noAccount: ManagementPreflight | undefined;
	for (const chainId of runtimes.servedChainIds) {
		const runtime = runtimes.runtimeFor(chainId);
		const deployed = await runtime.isAccountDeployed(walletAddress);
		if (deployed === false) continue;
		if (deployed === null) {
			unavailable ??= {
				state: "unavailable",
				message: `${runtimes.descriptorFor(chainId).name} could not be reached`,
			};
			continue;
		}
		const result = await preflightManagement({ runtime, walletAddress });
		switch (result.state) {
			// A sponsored answer needed the session, so it is still alive: no later chain can end it.
			case "sponsored":
			case "session-ended":
				return result;
			case "not-applicable":
				notApplicable ??= result;
				break;
			case "refused":
				if (
					!refusal ||
					(!isPaymasterTenantRefusal(result) &&
						isPaymasterTenantRefusal(refusal))
				)
					refusal = result;
				break;
			case "unavailable":
				unavailable ??= result;
				break;
			case "no-account":
				noAccount ??= result;
				break;
		}
	}
	return (
		notApplicable ??
		refusal ??
		unavailable ??
		noAccount ?? { state: "not-deployed" }
	);
}
