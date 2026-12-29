import type { TimelockOperation } from "@appliedblockchain/giano-paymaster-sdk";
import { useEffect, useState } from "react";
import type { Address } from "viem";
import { useConsole } from "../shell/ConsoleContext";

/** Who scheduled an operation and when: its scheduling transaction's sender and its block's time. */
const scheduledCache = new Map<string, Promise<{ by: Address; at: number }>>();

export function useScheduled(operation: TimelockOperation) {
	const { timelock } = useConsole();
	const [scheduled, setScheduled] = useState<{ by: Address; at: number }>();
	const hash = operation.scheduledTransaction;
	const block = operation.scheduledBlock;
	useEffect(() => {
		if (!timelock || !hash || block === undefined) return;
		let cancelled = false;
		let pending = scheduledCache.get(hash);
		if (!pending) {
			const client = timelock.publicClient;
			pending = Promise.all([
				client.getTransaction({ hash }),
				client.getBlock({ blockNumber: block }),
			]).then(([transaction, header]) => ({
				by: transaction.from,
				at: Number(header.timestamp),
			}));
			pending.catch(() => scheduledCache.delete(hash));
			scheduledCache.set(hash, pending);
		}
		pending
			.then((value) => !cancelled && setScheduled(value))
			.catch(() => undefined);
		return () => {
			cancelled = true;
		};
	}, [timelock, hash, block]);
	return scheduled;
}
