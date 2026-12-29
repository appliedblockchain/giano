import type { GianoPaymasterClient } from "@appliedblockchain/giano-paymaster-sdk";
import { useEffect, useState } from "react";
import type { Address } from "viem";
import { describeError } from "../lib/format";

/**
 * Whether an address has code: an implementation without any would brick the proxy. `error` when
 * the check itself failed, so the form can say why it waits rather than stay disabled in silence.
 */
export function useHasCode(
	client: GianoPaymasterClient,
	address: Address | undefined,
): { hasCode: boolean | undefined; error: string | undefined } {
	const [found, setFound] = useState<{
		address: Address;
		code?: boolean;
		error?: string;
	}>();
	useEffect(() => {
		if (!address) return;
		let cancelled = false;
		client.publicClient.getCode({ address }).then(
			(code) => {
				if (!cancelled) setFound({ address, code: !!code && code !== "0x" });
			},
			(cause) => {
				if (!cancelled) setFound({ address, error: describeError(cause) });
			},
		);
		return () => {
			cancelled = true;
		};
	}, [client, address]);
	const current = found && found.address === address ? found : undefined;
	return { hasCode: current?.code, error: current?.error };
}
