import type { WalletRuntime, WalletRuntimes } from "../../src/runtimes";

/**
 * A `WalletRuntime` made of only the members a test plays. Each suite fakes a different part of
 * the runtime (the provider's answers, the injection, the pre-flight), so the parts are the
 * caller's; what is shared is that every fake is built here, and typed here.
 */
export function fakeRuntime(parts: Record<string, unknown>): WalletRuntime {
	return parts as unknown as WalletRuntime;
}

/** The chain's id and name, as every fake runtime and descriptor spells them. */
export const chainIdentity = (chainId: number) => ({
	chainId,
	chainName: `Chain ${chainId}`,
});

/**
 * The `WalletRuntimes` set over fake runtimes. `runtimeFor` is asked once per chain and its answer
 * kept, as the real set keeps its runtimes; it throws for a chain the test does not serve.
 */
export function fakeRuntimes({
	chainIds,
	runtimeFor,
	descriptorFor = (chainId) => ({ chainId, name: `Chain ${chainId}` }) as never,
	takeRegistration,
}: {
	chainIds: number[];
	runtimeFor: (chainId: number) => WalletRuntime;
	descriptorFor?: WalletRuntimes["descriptorFor"];
	takeRegistration?: WalletRuntimes["takeRegistration"];
}): WalletRuntimes {
	const cache = new Map<number, WalletRuntime>();
	return {
		servedChainIds: chainIds,
		runtimeFor: (chainId) => {
			const cached = cache.get(chainId);
			if (cached) return cached;
			const runtime = runtimeFor(chainId);
			cache.set(chainId, runtime);
			return runtime;
		},
		descriptorFor,
		...(takeRegistration ? { takeRegistration } : {}),
	};
}
