import type { Address, Chain, PublicClient, Transport } from "viem";
import type { BundlerClient, SmartAccount } from "viem/account-abstraction";
import type { GianoSmartAccountImplementation } from "../account";
import { GianoNotConnectedError } from "./errors";

/**
 * What one provider holds while it runs: the connected account and the chain-bound resources. One
 * object, created by `createGianoProvider` and passed to each part of the provider, so every part
 * reads the value in force at the moment it reads, never a copy.
 */
export type ProviderState = {
	smartAccount: SmartAccount<GianoSmartAccountImplementation> | null;
	chain: Chain | undefined;
	transport: Transport | undefined;
	client: PublicClient | undefined;
	// Chain-bound state, swapped as one unit by wallet_switchEthereumChain. Leaving any of it
	// behind on a chain change is the latent defect this fixes: with two chains configured it
	// would silently submit user operations to the PREVIOUS chain's bundler.
	bundler: BundlerClient | undefined;
	factoryAddress: Address | undefined;
};

export const createProviderState = (): ProviderState => ({
	smartAccount: null,
	chain: undefined,
	transport: undefined,
	client: undefined,
	bundler: undefined,
	factoryAddress: undefined,
});

export type ChainAccessors = {
	requireChain: () => Chain;
	requireClient: () => PublicClient;
	requireBundler: () => BundlerClient;
	requireFactoryAddress: () => Address;
};

// The chain-bound state is set by the initial selectChain call and replaced as one unit on every
// switch. createGianoProvider throws if that call fails, so after construction these accessors
// only throw if the provider is used while it is being built.
export const createChainAccessors = (state: ProviderState): ChainAccessors => ({
	requireChain: () => {
		if (!state.chain)
			throw new GianoNotConnectedError(
				"Giano not connected: no chain selected",
			);
		return state.chain;
	},
	requireClient: () => {
		if (!state.client)
			throw new GianoNotConnectedError("Giano not connected: no chain client");
		return state.client;
	},
	requireBundler: () => {
		if (!state.bundler)
			throw new GianoNotConnectedError("Giano not connected: no bundler");
		return state.bundler;
	},
	requireFactoryAddress: () => {
		if (!state.factoryAddress)
			throw new GianoNotConnectedError(
				"Giano not connected: no factory address",
			);
		return state.factoryAddress;
	},
});
