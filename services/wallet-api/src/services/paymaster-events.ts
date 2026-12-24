import type { Address } from "viem";
import { parseAbiItem } from "viem";

/** The paymaster's events the watcher ingests (paymaster-watcher.ts). */
export const PAYMASTER_EVENTS = {
	sponsored: parseAbiItem(
		"event Sponsored(bytes16 indexed tenantId, address indexed sender, bytes32 indexed userOpHash, uint256 gasCostWei, uint256 feeWei, uint256 overheadWei, uint256 newBalance, bool success)",
	),
	deficit: parseAbiItem(
		"event SponsorshipDeficit(bytes16 indexed tenantId, bytes32 indexed userOpHash, uint256 shortfallWei, uint256 totalDeficitWei)",
	),
	funded: parseAbiItem(
		"event TenantFunded(bytes16 indexed tenantId, address indexed from, uint256 amount, uint256 deficitCleared, uint256 newBalance)",
	),
	withdrawn: parseAbiItem(
		"event TenantWithdrawn(bytes16 indexed tenantId, address indexed to, uint256 amount, uint256 newBalance)",
	),
	registered: parseAbiItem(
		"event TenantRegistered(bytes16 indexed tenantId, address indexed withdrawAddress, string slug)",
	),
	withdrawAddressChanged: parseAbiItem(
		"event TenantWithdrawAddressChanged(bytes16 indexed tenantId, address oldAddress, address newAddress)",
	),
} as const;

export type PaymasterEventName = keyof typeof PAYMASTER_EVENTS;

/** The arguments the watcher reads from each event. */
export type PaymasterEventArgs = {
	sponsored: {
		tenantId: `0x${string}`;
		sender: Address;
		userOpHash: `0x${string}`;
		gasCostWei: bigint;
		feeWei: bigint;
		overheadWei: bigint;
		newBalance: bigint;
		success: boolean;
	};
	deficit: {
		tenantId: `0x${string}`;
		totalDeficitWei: bigint;
		shortfallWei: bigint;
	};
	funded: { tenantId: `0x${string}`; newBalance: bigint };
	withdrawn: { tenantId: `0x${string}`; newBalance: bigint };
	registered: {
		tenantId: `0x${string}`;
		withdrawAddress: Address;
		slug: string;
	};
	withdrawAddressChanged: { tenantId: `0x${string}`; newAddress: Address };
};

/** A mined log of one of the events, as far as the watcher reads it. */
export type PaymasterEventLog = {
	args: unknown;
	blockNumber: bigint;
	logIndex: number;
};

/**
 * A log's arguments, typed for its event. The one cast in the watcher: `getLogs` filters by the
 * event, so the arguments are that event's.
 */
export function eventArgs<K extends PaymasterEventName>(
	_event: K,
	entry: PaymasterEventLog,
): PaymasterEventArgs[K] {
	return entry.args as PaymasterEventArgs[K];
}

/** The logs in the order the chain emitted them: by block, then by position in the block. */
export function inChainOrder<T extends PaymasterEventLog>(
	logs: readonly T[],
): T[] {
	return [...logs].sort((a, b) =>
		a.blockNumber === b.blockNumber
			? a.logIndex - b.logIndex
			: a.blockNumber < b.blockNumber
				? -1
				: 1,
	);
}
