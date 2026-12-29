import { toRpcError } from "../../requests";
import type { WalletRuntime } from "../../runtimes";
import type { HostContext, RequestContext } from "../context";

/**
 * openspec app-sign-out: the connected application gets the value that ends this session, to use
 * on its own sign-out. It can do nothing else, so the user is not asked. Null when signed out.
 */
export async function handleSignOutHandle(
	host: HostContext,
	runtime: WalletRuntime,
	_method: string,
	_params: unknown,
	context: RequestContext,
): Promise<string | null> {
	host.requireGrant(context.dappOrigin);
	try {
		return await runtime.injection.getSignOutHandle();
	} catch (error) {
		// Not null: the application would take it for a wallet that has none, and never ask again.
		throw toRpcError(error, runtime.injection.isWalletApiUrl);
	}
}
