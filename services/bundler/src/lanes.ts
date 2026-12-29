import type { Address } from "viem";
import type { PrivateKeyAccount } from "viem/accounts";

/**
 * Executor lanes: each executor key holds at most one transaction in flight, so its nonce never has
 * a gap. An operation takes a free lane, or waits its turn for the next one released.
 */

/**
 * A lane's state across a status read, from before and after its nonces are read: busy if it was
 * either time, since the transaction it held. A transaction mined during the read would otherwise
 * pair the pending nonce read before with an idle lane, which reads as stuck.
 */
export function laneAcrossRead(
	before: { busy: boolean; since: number | undefined },
	after: { busy: boolean; since: number | undefined },
): { busy: boolean; busySince: number | undefined } {
	return {
		busy: before.busy || after.busy,
		busySince: after.busy ? after.since : before.since,
	};
}

export type Lanes = ReturnType<typeof createLanes>;

export function createLanes(executors: PrivateKeyAccount[]) {
	const idle: PrivateKeyAccount[] = [...executors];
	const waiting: Array<(executor: PrivateKeyAccount) => void> = [];
	/** When each busy lane took the transaction it holds: a lane held far longer is stuck (B7). */
	const busySince = new Map<Address, number>();
	const acquire = () =>
		new Promise<PrivateKeyAccount>((resolve) => {
			const executor = idle.shift();
			if (executor) {
				busySince.set(executor.address, Date.now());
				resolve(executor);
			} else
				waiting.push((handed) => {
					busySince.set(handed.address, Date.now());
					resolve(handed);
				});
		});
	const release = (executor: PrivateKeyAccount) => {
		const next = waiting.shift();
		if (next) next(executor);
		else {
			busySince.delete(executor.address);
			idle.push(executor);
		}
	};
	return {
		acquire,
		release,
		/** Whether the executor's lane holds a transaction (or is being handed one). */
		busy: (executor: PrivateKeyAccount): boolean => !idle.includes(executor),
		/** When (ms since the epoch) the lane took what it holds; undefined while idle. */
		since: (address: Address): number | undefined => busySince.get(address),
	};
}
