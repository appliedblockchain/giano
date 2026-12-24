import { and, ne, sql } from "drizzle-orm";
import type { Tx } from "../db/index.js";
import {
	tenantHistory,
	type tenantHistoryActions,
	tenants,
} from "../db/schema.js";
import { ApiError } from "../errors.js";
import type { Tenant } from "./tenant-schema.js";

/**
 * What every tenant write shares: the refusal it throws, the deployment-wide lock and origin-claim
 * check that keep one origin from resolving to two tenants, and the history row.
 */

export type TenantHistoryAction = (typeof tenantHistoryActions)[number];

/**
 * A refused tenant write, carrying the HTTP status and error code the platform API returns. The
 * error handler answers it: a route catches it only to reshape one (`invalid-tenant`).
 */
export class TenantWriteError extends ApiError {
	constructor(
		status: number,
		code: string,
		message: string,
		detail: Record<string, unknown> = {},
	) {
		super(status, code, message, detail);
		this.name = "TenantWriteError";
	}
}

/**
 * Serialises every write of `wallet_origin` or `expected_origins` across the deployment, for the
 * length of the transaction. Postgres cannot put a unique constraint across array elements, so
 * this lock is what makes the origin-claim check race-free. Tenant writes are rare, so one lock
 * per deployment costs nothing.
 */
export async function lockTenantWrites(tx: Tx): Promise<void> {
	await tx.execute(
		sql`SELECT pg_advisory_xact_lock(hashtext('giano:tenant-origin-claims'))`,
	);
}

export type OriginClaimClash = {
	origin: string;
	slug: string;
	status: Tenant["status"];
};

/**
 * Finds another tenant — in ANY lifecycle state, deleted included (H-d) — that already claims one
 * of `claims`. Takes the tenant-write lock first, so the answer holds until the transaction ends.
 */
export async function checkOriginClaims(
	tx: Tx,
	{ selfId, claims }: { selfId: string | null; claims: string[] },
): Promise<OriginClaimClash | null> {
	await lockTenantWrites(tx);
	if (claims.length === 0) return null;
	const list = sql`ARRAY[${sql.join(
		claims.map((claim) => sql`${claim}`),
		sql`, `,
	)}]::text[]`;
	const [row] = await tx
		.select({
			slug: tenants.slug,
			walletOrigin: tenants.walletOrigin,
			expectedOrigins: tenants.expectedOrigins,
			status: tenants.status,
		})
		.from(tenants)
		.where(
			and(
				selfId ? ne(tenants.id, selfId) : undefined,
				sql`(${tenants.walletOrigin} = ANY(${list}) OR ${tenants.expectedOrigins} && ${list})`,
			),
		)
		.limit(1);
	if (!row) return null;
	const origin = claims.find(
		(claim) =>
			claim === row.walletOrigin || row.expectedOrigins.includes(claim),
	);
	// The query matched this row on one of the claims, so one of them is always found.
	if (origin === undefined) {
		throw new Error(`tenant ${row.slug} matched none of the claimed origins`);
	}
	return { origin, slug: row.slug, status: row.status };
}

const UNIQUE_TENANT_FIELDS: Record<string, string> = {
	tenants_pkey: "id",
	tenants_slug_key: "slug",
	tenants_wallet_origin_key: "walletOrigin",
	tenants_rp_id_key: "rpId",
};

/**
 * The tenant field a unique violation is about, or null if the error is not one. drizzle-orm
 * ≥0.44 wraps the driver error in a DrizzleQueryError and keeps the pg error as `cause`.
 */
export function tenantUniqueViolation(error: unknown): string | null {
	if (typeof error !== "object" || error === null) return null;
	const { code, constraint, cause } = error as {
		code?: string;
		constraint?: string;
		cause?: unknown;
	};
	if (code === "23505" && constraint && constraint in UNIQUE_TENANT_FIELDS)
		return UNIQUE_TENANT_FIELDS[constraint];
	return tenantUniqueViolation(cause);
}

/** A tenant row as history records it. Tenants carry no key material, so nothing is redacted. */
export function tenantSnapshot(row: Tenant): Record<string, unknown> {
	return {
		...row,
		createdAt: row.createdAt.toISOString(),
		updatedAt: row.updatedAt.toISOString(),
		statusChangedAt: row.statusChangedAt?.toISOString() ?? null,
	};
}

export async function appendTenantHistory(
	tx: Tx,
	entry: {
		tenantId: string;
		action: TenantHistoryAction;
		actor: string;
		platformAdminSessionId?: string | null;
		before: Tenant | null;
		after: Tenant | null;
		detail?: Record<string, unknown> | null;
	},
): Promise<void> {
	await tx.insert(tenantHistory).values({
		tenantId: entry.tenantId,
		action: entry.action,
		actor: entry.actor,
		platformAdminSessionId: entry.platformAdminSessionId ?? null,
		before: entry.before ? tenantSnapshot(entry.before) : null,
		after: entry.after ? tenantSnapshot(entry.after) : null,
		detail: entry.detail ?? null,
	});
}
