import type { GianoPaymasterClient } from "@appliedblockchain/giano-paymaster-sdk";
import { useCallback, useEffect, useRef, useState } from "react";
import { type Address, zeroAddress } from "viem";
import { describeError } from "../lib/format";

/**
 * The implementation behind the paymaster proxy, from the ERC-1967 slot (or, on an RPC that refuses
 * eth_getStorageAt, the proxy's latest Upgraded event, which Health reports as not verified),
 * re-read with every console refresh: an executed upgrade changes it, and nothing else announces that.
 */
export function useImplementation(
	client: GianoPaymasterClient,
	/** A trigger: a new value re-reads. */
	block: bigint | undefined,
) {
	const [implementation, setImplementation] = useState<Address>();
	const [error, setError] = useState<string>();
	// Right after an upgrade an older read can land last: only the latest read's answer is kept.
	const generation = useRef(0);

	const read = useCallback(async () => {
		const current = ++generation.current;
		try {
			const { address } = await client.getImplementation();
			if (generation.current !== current) return;
			// An empty slot is not a proxy: say so, rather than show 0x000… as the implementation.
			if (address === zeroAddress) {
				setError(
					`${client.address} has no ERC-1967 implementation: it is not a UUPS proxy`,
				);
				return;
			}
			setImplementation(address);
			setError(undefined);
		} catch (cause) {
			if (generation.current === current) setError(describeError(cause));
		}
	}, [client]);

	// biome-ignore lint/correctness/useExhaustiveDependencies: `block` is a trigger: re-read with every console refresh
	useEffect(() => {
		void read();
	}, [read, block]);

	return { implementation, error, read };
}
