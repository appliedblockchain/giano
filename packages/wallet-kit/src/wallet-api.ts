import {
	createWalletManagementApi,
	type WalletManagementApi,
} from "@appliedblockchain/giano-wallet-core";
import type { WalletRuntime } from "./runtimes";

/**
 * wallet-api's management API with a runtime's session: the one place the kit builds it.
 *
 * A session wallet-api refuses is reported to the runtime's injection, which ends it, unless
 * `reportUnauthorized` is false: then the refusal only fails the call.
 */
export function managementApiFor(
	walletApiUrl: string,
	runtime: WalletRuntime,
	{ reportUnauthorized = true }: { reportUnauthorized?: boolean } = {},
): WalletManagementApi {
	return createWalletManagementApi({
		apiUrl: walletApiUrl,
		getSessionToken: () => runtime.injection.getSessionToken(),
		...(reportUnauthorized
			? {
					onUnauthorized: (token) => runtime.injection.onUnauthorized(token),
				}
			: {}),
	});
}
