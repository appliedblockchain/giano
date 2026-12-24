import {
	assessHealth,
	type PaymasterOverview,
	type TimelockConfig,
	timelockDelays,
} from "@appliedblockchain/giano-paymaster-sdk";
import { useMemo } from "react";
import type { Deployment } from "../config";
import { type ConsoleHealth, withReads } from "../lib/health";
import type { ImplementationState } from "./useImplementation";

/**
 * The deployment's health: `assessHealth` over the overview on screen, with what an overview
 * cannot say (B2). The timelock comes from the deployment's config and the console's one read of
 * it; the implementation's code is matched to a contracts release.
 *
 * The implementation is the console's one read of it (`useImplementation`). An empty slot is a
 * finding (not a UUPS proxy), not a failed read. An address read from the proxy's Upgraded logs,
 * on an RPC that refuses eth_getStorageAt, is not verified: the implementation check is then a
 * warning, not a pass.
 *
 * A check whose input has not been read is `pending`, and one whose read failed is a warning: never
 * left out, so Health cannot say "every check passes" about something it did not check.
 */
export function useHealth({
	overview,
	implementation: { implementation, error: implementationError },
	deployment,
	timelockConfig,
	timelockError,
	timelockConfigError,
}: {
	overview: PaymasterOverview | undefined;
	/** The console's read of the implementation (useImplementation). */
	implementation: ImplementationState;
	deployment: Deployment;
	timelockConfig: TimelockConfig | undefined;
	timelockError: string | undefined;
	/** The last config read failed (useTimelockAccess's configError). */
	timelockConfigError?: string;
}): ConsoleHealth | undefined {
	return useMemo(() => {
		if (!overview) return undefined;
		const { timelockAddress, timelockDelays: expected } = deployment;
		const report = assessHealth(overview, {
			timelock:
				timelockAddress && timelockConfig
					? {
							address: timelockAddress,
							delays: timelockDelays(timelockConfig),
							expected,
						}
					: undefined,
			implementation,
		});
		return withReads(report, {
			implementationRead: implementation !== undefined,
			implementationError,
			timelockConfigured: timelockAddress !== undefined,
			timelockRead: timelockConfig !== undefined,
			timelockError,
			timelockStaleError: timelockConfigError,
		});
	}, [
		timelockConfigError,
		overview,
		deployment,
		timelockConfig,
		timelockError,
		implementation,
		implementationError,
	]);
}
