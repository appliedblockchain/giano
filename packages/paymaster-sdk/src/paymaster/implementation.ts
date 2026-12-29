import {
	proxyImplementationWithSource,
	type UpgradedLogWalkOptions,
} from "@appliedblockchain/giano-contracts";
import { type Address, type Hex, zeroAddress } from "viem";
import { PaymasterSdkError } from "../errors";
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

/**
 * The proxy's implementation and where the address came from: the ERC-1967 slot, or, on an RPC that
 * refuses `eth_getStorageAt`, the proxy's latest `Upgraded` event. The zero address for an empty
 * slot. See `GianoPaymasterClient.readImplementationWithSource`.
 */
export async function readProxyImplementation(
	publicClient: PaymasterPublicClient,
	proxy: Address,
	deployBlock: bigint | undefined,
	options: UpgradedLogWalkOptions,
): Promise<{ address: Address; source: "slot" | "logs" }> {
	const { implementation, source } = await proxyImplementationWithSource(
		publicClient,
		proxy,
		{
			fromBlock: deployBlock,
			maxChunks: IMPLEMENTATION_LOG_REQUESTS_PER_READ,
			...options,
		},
	);
	return { address: implementation ?? zeroAddress, source };
}

/** `implementation`, or an error when the slot is empty: `proxy` is then not a proxy at all. */
export function requireImplementation(
	proxy: Address,
	implementation: Address,
): Address {
	// An empty slot is not a proxy: say so, rather than report 0x000… as the implementation.
	if (implementation === zeroAddress)
		throw new PaymasterSdkError(
			`${proxy} has no ERC-1967 implementation: it is not a UUPS proxy`,
		);
	return implementation;
}

/** The implementation with its runtime code; no code is read for an empty slot. */
export async function implementationCode(
	publicClient: PaymasterPublicClient,
	{ address, source }: { address: Address; source: "slot" | "logs" },
): Promise<{
	address: Address;
	code: Hex | undefined;
	source: "slot" | "logs";
}> {
	if (address === zeroAddress) return { address, code: undefined, source };
	return {
		address,
		code: await publicClient.getCode({ address }),
		source,
	};
}
