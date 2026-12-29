import type { GianoPaymasterClient } from "@appliedblockchain/giano-paymaster-sdk";
import { useEffect, useState } from "react";
import { useConsole } from "../shell/ConsoleContext";
import { useNow } from "../shell/Header";

/**
 * The chain's clock: the latest block's timestamp, read with every console refresh and carried
 * forward by the browser's clock between reads. The EntryPoint judges `withdrawTime` by
 * `block.timestamp`, and a devnet's chain time can be far from the browser's.
 */
export function useChainNow(client: GianoPaymasterClient): number {
	const { block } = useConsole();
	const wall = useNow(15_000) / 1000;
	const [offset, setOffset] = useState(0);
	// biome-ignore lint/correctness/useExhaustiveDependencies: `block` is a trigger: re-read with every console refresh
	useEffect(() => {
		let cancelled = false;
		client.publicClient.getBlock().then(
			(latest) => {
				if (!cancelled) setOffset(Number(latest.timestamp) - Date.now() / 1000);
			},
			() => undefined, // the browser's clock stands in until a read succeeds
		);
		return () => {
			cancelled = true;
		};
	}, [client, block]);
	return wall + offset;
}
