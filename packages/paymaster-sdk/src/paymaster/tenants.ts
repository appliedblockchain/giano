import type { gianoPaymasterAbi } from "@appliedblockchain/giano-contracts";
import {
	type Address,
	BaseError,
	ContractFunctionRevertedError,
	ContractFunctionZeroDataError,
	ExecutionRevertedError,
	type Hex,
	InternalRpcError,
} from "viem";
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

/**
 * The size of the on-chain roster, or `undefined` when the paymaster has none: its implementation
 * predates `tenantCount`. A failure that is not the contract's answer is thrown.
 */
export async function readRosterSize(
	getTenantCount: () => Promise<bigint>,
): Promise<bigint | undefined> {
	try {
		return await getTenantCount();
	} catch (error) {
		if (isMissingFunctionError(error)) return undefined;
		throw error;
	}
}

/**
 * Whether a failed view call is the contract's own answer that the function does not exist: a
 * revert (a proxy reverts with no data on a selector its implementation lacks) or a call that
 * returned no data. Everything else is a failed read: an unreachable RPC, a timeout, a refusal by
 * the node, a rate limit.
 *
 * viem also reads a JSON-RPC internal error (-32603) as a revert, as some nodes report reverts
 * that way. A gateway reports its own failures with the same code, so that one counts as a revert
 * only when its text says so.
 */
export function isMissingFunctionError(error: unknown): boolean {
	if (!(error instanceof BaseError)) return false;
	if (
		error.walk(
			(cause) =>
				cause instanceof ContractFunctionZeroDataError ||
				cause instanceof ExecutionRevertedError,
		)
	)
		return true;
	const reverted = error.walk(
		(cause) => cause instanceof ContractFunctionRevertedError,
	);
	if (!reverted) return false;
	const root = error.walk() as {
		code?: unknown;
		details?: string;
		message?: string;
	};
	return (
		root.code !== InternalRpcError.code ||
		/revert/i.test(root.details ?? root.message ?? "")
	);
}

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

	// The roster views were added after the paymaster's first deployments, so a proxy that has not
	// been upgraded yet has no `tenantCount`. Only then is the roster rebuilt from logs, the only
	// way to enumerate before those views existed: this client stays usable against both, without
	// making every reader wait on an upgrade. A read that fails for any other reason is thrown.
	const total = await readRosterSize(reader.getTenantCount);
	let views: TenantView[];
	if (total === undefined) {
		views = await listTenantsFromLogs(reader, defaultFeeWei);
	} else {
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
