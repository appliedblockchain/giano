import type { buildApp } from "../app.js";
import { recordVerification } from "../services/chain-probe.js";
import {
	describeFailure,
	isFatalFailure,
	PAYMASTER_LOG_REQUESTS_AT_BOOT,
	probeDivergence,
	recoveryVerified,
	unverifiedImplementationWarning,
	verifyChain,
} from "../services/chain-verify.js";

type App = Awaited<ReturnType<typeof buildApp>>;

// ── Chain verification at boot (§3.5, §4.2) ──────────────────────────────────────
//
// Every configured chain is verified against the chain ITSELF, before serving traffic:
// endpoint identity, EntryPoint, release code and immutables at the chain's own factory, wallet
// implementation and paymaster, and the live factory cross-check. Structural misconfiguration
// refuses start-up; mere unreachability does not (S7, MC-92): the deployment starts,
// marks that chain unavailable, serves its other chains and retries in the background.
export async function verifyChainsAtBoot(app: App): Promise<{
	/**
	 * The probe address each admitted chain's factory derives (MC-22); a recovering chain must match it.
	 * Only a completed verification (recoveryVerified) enters it: a probe read before a later check
	 * timed out belongs to a chain that was never admitted, and must not become the reference.
	 */
	servedProbes: Map<number, string>;
	/** A configured chain failed structural verification: the caller must refuse to start. */
	fatal: boolean;
}> {
	const registry = app.chains;
	const servedProbes = new Map<number, string>();
	// Every probe read at boot, admitted or not: any divergence among them refuses start-up.
	const probeAddresses = new Map<number, string>();
	let fatal = false;
	for (const chain of registry.all) {
		const verification = await verifyChain(
			chain.descriptor,
			chain.publicClient,
			undefined,
			{ logRequests: PAYMASTER_LOG_REQUESTS_AT_BOOT },
		);
		for (const failure of verification.failures) {
			const line = describeFailure(chain.chainId, failure);
			if (isFatalFailure(failure)) {
				fatal = true;
				app.log.fatal({ chainId: chain.chainId, failure }, line);
			} else {
				app.log.warn(
					{
						chainId: chain.chainId,
						failure,
						err: verification.unreachableError,
					},
					line,
				);
			}
		}
		if (verification.implementationUnchecked)
			app.log.warn(
				{ chainId: chain.chainId },
				`chain ${chain.chainId}: no wallet implementation configured (walletApi.implementation, IMPLEMENTATION_ADDRESS) or registered — the factory's implementation was checked for release code and EntryPoint, but not compared with the chain's own`,
			);
		if (verification.paymasterImplementationUnverified)
			app.log.warn(
				{ chainId: chain.chainId },
				unverifiedImplementationWarning(chain.chainId),
			);
		// Not fatal, but not verified: served only once a background check completes.
		if (verification.failures.some((failure) => !isFatalFailure(failure))) {
			chain.status = "unavailable";
		}
		recordVerification(chain, verification);
		if (verification.probeAddress)
			probeAddresses.set(
				chain.chainId,
				verification.probeAddress.toLowerCase(),
			);
		if (recoveryVerified(verification))
			servedProbes.set(chain.chainId, verification.probeAddress.toLowerCase());
	}
	// MC-22: every served chain's factory must derive the SAME address for the same owner.
	// Comparing addresses alone would miss a factory at the right address running different
	// code; this catches it.
	const divergence = probeDivergence(probeAddresses);
	if (divergence) {
		fatal = true;
		app.log.fatal(
			{ probeAddresses: Object.fromEntries(probeAddresses) },
			divergence,
		);
	}
	if (fatal) {
		app.log.fatal(
			"refusing to start: a configured chain failed structural verification — see the failures above (MC-20, MC-49)",
		);
	}
	return { servedProbes, fatal };
}
