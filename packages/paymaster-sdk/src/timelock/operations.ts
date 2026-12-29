import { type Address, type Hash, type Hex, zeroAddress, zeroHash } from "viem";
import type { TimelockOperation, TimelockOperationCall } from "./types";

/** `TimelockController.OperationState`, in the contract's order. */
export const ON_CHAIN_STATES = ["unset", "waiting", "ready", "done"] as const;

/**
 * A decoded timelock log.
 *
 * Spelled out rather than inferred, as `SponsoredLog` is in the client: the read asks for every
 * event the ABI has, which widens viem's type to a union nobody can narrow usefully.
 */
export type TimelockLog = {
	eventName: string;
	args: {
		id?: Hex;
		index?: bigint;
		target?: Address;
		value?: bigint;
		data?: Hex;
		predecessor?: Hex;
		delay?: bigint;
		salt?: Hex;
	};
	blockNumber: bigint | null;
	logIndex: number | null;
	transactionHash: Hash | null;
};

type Assembling = Omit<TimelockOperation, "state" | "readyAt"> & {
	scheduled: Map<bigint, TimelockOperationCall>;
	executed: Map<bigint, TimelockOperationCall>;
};

/**
 * Groups logs into operations by id. Logs are taken in chain order, so an id cancelled and then
 * scheduled again ends up with its latest scheduling.
 */
export function assemble(
	logs: readonly TimelockLog[],
): Omit<TimelockOperation, "state" | "readyAt">[] {
	const ordered = [...logs].sort((a, b) =>
		a.blockNumber === b.blockNumber
			? (a.logIndex ?? 0) - (b.logIndex ?? 0)
			: Number((a.blockNumber ?? 0n) - (b.blockNumber ?? 0n)),
	);

	const byId = new Map<string, Assembling>();
	const entry = (id: Hex): Assembling => {
		const key = id.toLowerCase();
		let found = byId.get(key);
		if (!found) {
			found = {
				id,
				calls: [],
				predecessor: zeroHash,
				salt: zeroHash,
				complete: false,
				scheduled: new Map(),
				executed: new Map(),
			};
			byId.set(key, found);
		}
		return found;
	};

	for (const log of ordered) {
		const { args } = log;
		if (!args.id) continue;
		const block = log.blockNumber ?? undefined;
		const transaction = log.transactionHash ?? undefined;
		switch (log.eventName) {
			case "CallScheduled": {
				const operation = entry(args.id);
				// A fresh scheduling (index 0 again, after a cancel) replaces the previous one.
				if (args.index === 0n) {
					operation.scheduled.clear();
					operation.cancelledBlock = undefined;
					operation.cancelledTransaction = undefined;
				}
				operation.scheduled.set(args.index ?? 0n, {
					target: args.target ?? zeroAddress,
					value: args.value ?? 0n,
					data: args.data ?? "0x",
				});
				operation.predecessor = args.predecessor ?? zeroHash;
				operation.delay = args.delay;
				operation.scheduledBlock = block;
				operation.scheduledTransaction = transaction;
				break;
			}
			case "CallSalt":
				entry(args.id).salt = args.salt ?? zeroHash;
				break;
			case "CallExecuted": {
				const operation = entry(args.id);
				operation.executed.set(args.index ?? 0n, {
					target: args.target ?? zeroAddress,
					value: args.value ?? 0n,
					data: args.data ?? "0x",
				});
				operation.executedBlock = block;
				operation.executedTransaction = transaction;
				break;
			}
			case "Cancelled": {
				const operation = entry(args.id);
				operation.cancelledBlock = block;
				operation.cancelledTransaction = transaction;
				break;
			}
		}
	}

	return [...byId.values()].map(({ scheduled, executed, ...operation }) => {
		const source = scheduled.size > 0 ? scheduled : executed;
		const calls = [...source.entries()]
			.sort(([a], [b]) => Number(a - b))
			.map(([, call]) => call);
		// Indices are 0..n-1, so a scheduling whose every index is present is the whole operation.
		const complete =
			scheduled.size > 0 &&
			[...scheduled.keys()].every((index) => index < BigInt(scheduled.size));
		return { ...operation, calls, complete };
	});
}

export function latestBlock(operation: TimelockOperation): bigint {
	return (
		operation.executedBlock ??
		operation.cancelledBlock ??
		operation.scheduledBlock ??
		0n
	);
}
