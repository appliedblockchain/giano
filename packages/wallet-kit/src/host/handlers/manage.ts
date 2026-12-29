import {
	RPC_ERRORS,
	TransportRpcError,
} from "@appliedblockchain/giano-wallet-transport";
import type { WalletRuntime } from "../../runtimes";
import { type HostContext, type RequestContext, screenOf } from "../context";

/**
 * WM-54/WM-55: opening the management view, or only its pending members (openspec
 * pending-members-screen). Neither accepts parameters (WM-39: nothing pre-filled, nothing
 * preselected) and both return nothing (WM-40: no owner set, no names, no invites, no outcome
 * go back to the dApp). Neither needs a grant or a session: the view signs the user in.
 */
export async function handleManage(
	host: HostContext,
	runtime: WalletRuntime,
	method: string,
	params: unknown,
	context: RequestContext,
): Promise<null> {
	const { requests, refuseWhileConnectOpens } = host;
	// A wallet without the screen never gets here: the host refuses the method first (4200).
	const reviewing = method === "giano_reviewPendingMembers";
	const params_ = params as unknown[] | undefined;
	if (
		params_ !== undefined &&
		params_ !== null &&
		!(Array.isArray(params_) && params_.length === 0)
	) {
		throw new TransportRpcError(
			RPC_ERRORS.UNSUPPORTED_METHOD,
			"the management interface accepts no parameters from the application",
		);
	}
	refuseWhileConnectOpens();
	await requests.requestConsent({
		kind: reviewing ? "pending-members" : "manage",
		method,
		...screenOf(runtime, context.dappOrigin),
	});
	return null;
}
