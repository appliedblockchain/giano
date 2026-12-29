import {
	proxyImplementationWithSource,
	type UpgradedLogWalkOptions,
} from "@appliedblockchain/giano-contracts";
import { type Address, type Hex, zeroAddress } from "viem";
import type { PaymasterPublicClient } from "./types";

/** `bytes32(uint256(keccak256("eip1967.proxy.implementation")) - 1)`. Pinned in `test/client-upgrade.test.ts`. */
export const ERC1967_IMPLEMENTATION_SLOT: Hex =
	"0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";

/**
 * At most this many `eth_getLogs` requests per implementation read, when the RPC refuses
 * `eth_getStorageAt`. A read that stops at the limit throws, and the next read through the same
 * public client continues the search. Kept well below the platform read relay's 1,200 requests a
 * minute, so one read cannot use a console session's budget.
 */
export const IMPLEMENTATION_LOG_REQUESTS_PER_READ = 100;

/** How {@link GianoPaymasterClient.getImplementation} reads: the log walk's bounds, and the code. */
export type ImplementationReadOptions = UpgradedLogWalkOptions & {
	/** Also read the runtime code at the implementation. No code is read for an empty slot. */
	code?: boolean;
};

/**
 * The implementation behind the proxy. `address` is the zero address for an empty slot: the proxy
 * address is then not a UUPS proxy. `source` is `"slot"` when the address was read from the
 * ERC-1967 slot and `"logs"` when the RPC refuses `eth_getStorageAt` and it was read from the
 * proxy's latest `Upgraded` event. `code` is set only when it was asked for and there is some.
 */
export type PaymasterImplementation = {
	address: Address;
	source: "slot" | "logs";
	code?: Hex;
};

/** See `GianoPaymasterClient.getImplementation`. */
export async function readProxyImplementation(
	publicClient: PaymasterPublicClient,
	proxy: Address,
	deployBlock: bigint | undefined,
	{ code: withCode, ...walk }: ImplementationReadOptions,
): Promise<PaymasterImplementation> {
	const { implementation, source } = await proxyImplementationWithSource(
		publicClient,
		proxy,
		{
			fromBlock: deployBlock,
			maxChunks: IMPLEMENTATION_LOG_REQUESTS_PER_READ,
			...walk,
		},
	);
	const address = implementation ?? zeroAddress;
	if (!withCode || address === zeroAddress) return { address, source };
	return { address, source, code: await publicClient.getCode({ address }) };
}
