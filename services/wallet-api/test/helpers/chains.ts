import { defaultChainName } from "@appliedblockchain/giano-contracts";

/** The EntryPoint and factory the test chains name. */
export const TEST_ENTRY_POINT = "0x433709009B8330FDa32311DF1C2AFA402eD8D009";
export const TEST_FACTORY = "0x2222222222222222222222222222222222222222";

/** One chain of a test deployment; everything but what the test is about has a default. */
export type TestChain = {
	chainId?: number;
	name?: string;
	rpcUrl?: string;
	bundlerUrl?: string;
	entryPoint?: string;
	factory?: string;
	implementation?: string;
	sponsorshipPaymaster?: string;
	/** `walletApi.policy`: the relay policy fields the deployment's configuration sets. */
	policy?: Record<string, unknown>;
};

/** One entry of the GIANO_CHAINS document, as wallet-api reads it. */
export function chainEntry({
	chainId = 31337,
	name = defaultChainName(chainId),
	rpcUrl = "http://localhost:8545",
	bundlerUrl = "http://localhost:4337",
	entryPoint = TEST_ENTRY_POINT,
	factory = TEST_FACTORY,
	implementation,
	sponsorshipPaymaster,
	policy,
}: TestChain = {}) {
	return {
		chainId,
		name,
		rpcUrl,
		entryPoint,
		...(sponsorshipPaymaster ? { sponsorshipPaymaster } : {}),
		walletApi: {
			bundlerUrl,
			factory,
			...(implementation ? { implementation } : {}),
			...(policy ? { policy } : {}),
		},
	};
}

/**
 * The environment of a deployment that serves one chain: a GIANO_CHAINS document with one entry.
 * There is no other way to name a chain.
 */
export function oneChainEnv(chain: TestChain = {}): { GIANO_CHAINS: string } {
	return { GIANO_CHAINS: JSON.stringify([chainEntry(chain)]) };
}
