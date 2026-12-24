import { eq } from "drizzle-orm";
import type { Db } from "../db/index.js";
import { tenants } from "../db/schema.js";

/** The `tenant` label of a metric whose tenant cannot be resolved. */
export const UNKNOWN_TENANT_LABEL = "unknown";

/**
 * A tenant's slug by its id, for metric labels: every `tenant` label is the slug, never the UUID
 * (openspec service-metric-labels). A slug never changes, so a found one is kept; an id with no
 * tenant is looked up again the next time.
 */
export function createTenantSlugLookup(
	db: Pick<Db, "select">,
): (tenantId: string) => Promise<string | undefined> {
	const known = new Map<string, string>();
	return async (tenantId) => {
		const cached = known.get(tenantId);
		if (cached !== undefined) return cached;
		const [row] = await db
			.select({ slug: tenants.slug })
			.from(tenants)
			.where(eq(tenants.id, tenantId));
		if (row) known.set(tenantId, row.slug);
		return row?.slug;
	};
}
