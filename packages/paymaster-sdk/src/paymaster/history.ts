import type { Address, Hash, Hex } from "viem";
import type { AdminEvent } from "../admin-events";
import { toTenantId, toTenantUuid } from "../tenant-id";
import type { SponsorshipRecord } from "../types";

/**
 * A decoded `Sponsored` log.
 *
 * Spelled out rather than inferred: the event filter is built conditionally, which widens viem's
 * return type to the undecoded shape, and an inferred `any` here would silently drop a field if
 * the event ever gained one.
 */
export type SponsoredLog = {
	args: {
		tenantId: Hex;
		sender: Address;
		userOpHash: Hex;
		gasCostWei: bigint;
		feeWei: bigint;
		overheadWei: bigint;
		newBalance: bigint;
		success: boolean;
	};
	blockNumber: bigint | null;
	transactionHash: Hash | null;
};

export function toSponsorshipRecord(log: SponsoredLog): SponsorshipRecord {
	const { args } = log;
	return {
		tenantId: args.tenantId,
		uuid: toTenantUuid(args.tenantId),
		sender: args.sender,
		userOpHash: args.userOpHash,
		gasCostWei: args.gasCostWei,
		feeWei: args.feeWei,
		overheadWei: args.overheadWei,
		newBalanceWei: args.newBalance,
		success: args.success,
		blockNumber: log.blockNumber ?? 0n,
		transactionHash: log.transactionHash ?? ("0x" as Hash),
	};
}

/**
 * The admin events that are about one tenant: its own events, the timelock calls that change it,
 * and the cancellations of those calls.
 *
 * `Cancelled` carries only the operation's id: it is the tenant's when the operation is, or a
 * cancelled change would read as still pending. With `allCancellations`, every `Cancelled` is
 * kept, for a caller that pages through windows and matches them to operations itself.
 */
export function eventsAboutTenant<
	T extends Pick<AdminEvent, "kind" | "args" | "tenant" | "call">,
>(logs: readonly T[], tenantId: string, allCancellations?: boolean): T[] {
	const tenant = toTenantId(tenantId).toLowerCase();
	const about = (event: T) =>
		event.tenant?.id.toLowerCase() === tenant ||
		event.call?.decoded?.args.some(
			(arg) => typeof arg === "string" && arg.toLowerCase() === tenant,
		);
	const operations = new Set(
		logs
			.filter((event) => event.call && about(event))
			.map((event) => String(event.args.id)),
	);
	return logs.filter(
		(event) =>
			about(event) ||
			(event.kind === "Cancelled" &&
				(allCancellations || operations.has(String(event.args.id)))),
	);
}
