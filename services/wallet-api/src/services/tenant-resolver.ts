import { and, eq, sql } from "drizzle-orm";
import type { Db } from "../db/index.js";
import { tenantAdminKeys, tenants } from "../db/schema.js";
import type { Tenant } from "./tenant-schema.js";

/** Strips an optional :port (Host header form) down to the hostname. */
export function hostHeaderToHostname(hostHeader: string): string | null {
	try {
		return new URL(`http://${hostHeader}`).hostname;
	} catch {
		return null;
	}
}

export type TenantService = ReturnType<typeof createTenantService>;

/**
 * Every resolver that decides which tenant a REQUEST belongs to answers for active tenants only:
 * a suspended or deleted tenant is indistinguishable from an unknown one everywhere
 * (specs/PLATFORM-ADMIN-SPECS.md §8). Resolution stays per request from the database, with no
 * cache, so a lifecycle change is in force on the next request on every replica.
 */
const isActive = eq(tenants.status, "active");

export function createTenantService(db: Db) {
	return {
		/** The session path: a session whose tenant is not active authorises nothing. */
		async getActiveById(id: string): Promise<Tenant | null> {
			return (
				(await db.query.tenants.findFirst({
					where: and(eq(tenants.id, id), isActive),
				})) ?? null
			);
		},

		/**
		 * Any lifecycle state — for platform admin routes and background accounting, never for deciding
		 * whether a request may act as the tenant. Named so that choice is visible at the call site.
		 */
		async getByIdAnyStatus(id: string): Promise<Tenant | null> {
			return (
				(await db.query.tenants.findFirst({ where: eq(tenants.id, id) })) ??
				null
			);
		},

		/** Resolves a browser Origin header: exact wallet_origin or expected_origins member. */
		async getByOrigin(origin: string): Promise<Tenant | null> {
			const row = await db.query.tenants.findFirst({
				where: and(
					sql`(${tenants.walletOrigin} = ${origin} OR ${origin} = ANY(${tenants.expectedOrigins}))`,
					isActive,
				),
			});
			return row ?? null;
		},

		/** Resolves a Host header (may carry a port) by rp_id. */
		async getByHost(hostHeader: string): Promise<Tenant | null> {
			const hostname = hostHeaderToHostname(hostHeader);
			if (!hostname) return null;
			return (
				(await db.query.tenants.findFirst({
					where: and(eq(tenants.rpId, hostname), isActive),
				})) ?? null
			);
		},

		/** Resolves an admin key hash to its tenant (O(1) unique-index lookup). */
		async getByAdminKeyHash(
			keyHash: string,
		): Promise<{ tenant: Tenant; keyId: string; keyHash: string } | null> {
			const [row] = await db
				.select({
					tenant: tenants,
					keyId: tenantAdminKeys.id,
					keyHash: tenantAdminKeys.keyHash,
				})
				.from(tenantAdminKeys)
				.innerJoin(tenants, eq(tenantAdminKeys.tenantId, tenants.id))
				.where(and(eq(tenantAdminKeys.keyHash, keyHash), isActive))
				.limit(1);
			return row ?? null;
		},

		/** CORS delegate lookup: any active tenant's cors_origins (or wallet origin itself). */
		async isCorsOrigin(origin: string): Promise<boolean> {
			const row = await db.query.tenants.findFirst({
				where: and(
					sql`(${tenants.walletOrigin} = ${origin} OR ${origin} = ANY(${tenants.corsOrigins}))`,
					isActive,
				),
			});
			return !!row;
		},
	};
}
