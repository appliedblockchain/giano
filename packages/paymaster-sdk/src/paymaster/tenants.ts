import type { gianoPaymasterAbi } from "@appliedblockchain/giano-contracts";
import type { Address, Hex } from "viem";
import { PaymasterSdkError } from "../errors";
import type { ContractIo } from "../internal/contract";
import { toTenantId, toTenantUuid } from "../tenant-id";
import type { Tenant, TenantView } from "../types";
import type { TenantListOptions } from "./types";

/** How many tenants to pull per `getTenants` page. */
const TENANT_PAGE_SIZE = 200n;

/** The reads a roster needs, as the client makes them. */
export type TenantReader = {
	read: ContractIo<typeof gianoPaymasterAbi>["read"];
	getTenantCount: () => Promise<bigint>;
	getTenantSlugs: () => Promise<{ slugs: Map<Hex, string> }>;
};

/** A decoded `TenantRegistered` log, as far as a slug needs it. */
export type TenantRegisteredLog = {
	args: { tenantId?: Hex; slug?: string };
};

/** One tenant's record and the fee in force for it. Throws for a tenant that is not registered. */
export async function readTenantView(
	read: TenantReader["read"],
	paymaster: Address,
	tenantId: string,
): Promise<TenantView> {
	const id = toTenantId(tenantId);
	const [tenant, effectiveFeeWei] = await Promise.all([
		read("getTenant", [id]),
		read("feeFor", [id]),
	]);
	if (!tenant.registered) {
		throw new PaymasterSdkError(
			`tenant ${id} is not registered on paymaster ${paymaster}`,
		);
	}
	return toTenantView(id, tenant, effectiveFeeWei);
}

/** The whole roster, paged, with slugs when asked. See `GianoPaymasterClient.listTenants`. */
export async function listTenantViews(
	reader: TenantReader,
	options: TenantListOptions,
): Promise<readonly TenantView[]> {
	const defaultFeeWei = await reader.read("defaultFeeWei");

	let views: TenantView[];
	try {
		const total = await reader.getTenantCount();
		views = [];
		for (let start = 0n; start < total; start += TENANT_PAGE_SIZE) {
			const [ids, records] = await reader.read("getTenants", [
				start,
				TENANT_PAGE_SIZE,
			]);
			ids.forEach((id, index) => {
				const record = records[index];
				const fee = record.hasFeeOverride
					? record.feeWeiOverride
					: defaultFeeWei;
				views.push(toTenantView(id, record, fee));
			});
		}
	} catch {
		// The roster views were added after the paymaster's first deployments, so a proxy that has
		// not been upgraded yet has no `tenantCount` and reverts here. Falling back to the log scan
		// — the only way to enumerate before those views existed — keeps this client usable against
		// both, rather than making every reader wait on an upgrade.
		views = await listTenantsFromLogs(reader, defaultFeeWei);
	}

	if (!options.withSlugs) return views;

	// Slugs come from a window of logs, so some tenants will have none — see `getTenantSlugs`.
	// A view without a slug still carries the tenant's id, which is its real on-chain identity, so
	// the roster is complete either way and it is the label that is best-effort.
	const { slugs } = await reader.getTenantSlugs();
	return views.map((view) => ({ ...view, slug: slugs.get(view.id) }));
}

/**
 * Roster reconstruction for a paymaster predating the on-chain roster. See {@link listTenantViews}.
 *
 * This path enumerates from the same windowed log read, so on a legacy proxy the roster it
 * returns covers that window and not the whole history — which is why `hasOnChainRoster`
 * exists for a caller to surface. Registration logs were never a reliable enumeration anyway: a
 * node is free to prune history a caller has no way to ask for.
 */
async function listTenantsFromLogs(
	reader: TenantReader,
	defaultFeeWei: bigint,
): Promise<TenantView[]> {
	const ids = [...(await reader.getTenantSlugs()).slugs.keys()];
	const records = await Promise.all(
		ids.map((id) => reader.read("getTenant", [id])),
	);

	return ids
		.map((id, index) => ({ id, record: records[index] }))
		.filter(({ record }) => record.registered)
		.map(({ id, record }) =>
			toTenantView(
				id,
				record,
				record.hasFeeOverride ? record.feeWeiOverride : defaultFeeWei,
			),
		);
}

/** Tenant id → slug, from `TenantRegistered` logs. A later registration log wins. */
export function slugsOf(
	logs: readonly TenantRegisteredLog[],
): Map<Hex, string> {
	const slugs = new Map<Hex, string>();
	for (const { args } of logs) {
		if (args.tenantId && args.slug !== undefined)
			slugs.set(args.tenantId, args.slug);
	}
	return slugs;
}

/** Adds the derived fields a caller would otherwise recompute at every call site. */
export function toTenantView(
	id: Hex,
	tenant: Tenant,
	effectiveFeeWei: bigint,
): TenantView {
	return {
		...tenant,
		id,
		uuid: toTenantUuid(id),
		effectiveFeeWei,
		status:
			tenant.deficit > 0n
				? "in-deficit"
				: !tenant.enabled
					? "disabled"
					: tenant.balance === 0n
						? "unfunded"
						: "active",
	};
}
