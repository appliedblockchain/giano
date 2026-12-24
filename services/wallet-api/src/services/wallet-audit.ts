import type { FastifyInstance } from "fastify";
import type { Db, Tx } from "../db/index.js";
import { walletManagementLog } from "../db/schema.js";
import type { SessionContext } from "./sessions.js";
import { createTenantSlugLookup, UNKNOWN_TENANT_LABEL } from "./tenant-slug.js";

/**
 * The wallet-management audit trail (WM-50, WM-51, WM-52): the one place `wallet_management_log`
 * is written from.
 */

export type WalletAuditRow = typeof walletManagementLog.$inferInsert;

/** Who an audit row is attributed to: a session, or a tenant and user with no session. */
export type WalletAuditActor =
	| Pick<SessionContext, "tenantId" | "userId" | "sessionId">
	| { tenantId: string; userId: string | null; sessionId: null };

/**
 * Writes audit rows and counts nothing: for a caller that has never counted its rows (closing
 * member invites), or that writes inside a transaction.
 */
export async function insertWalletAudit(
	executor: Db | Tx,
	rows: WalletAuditRow[],
): Promise<void> {
	await executor.insert(walletManagementLog).values(rows);
}

/**
 * Writes one audit row and counts it in `giano_wallet_management_events_total`, under the tenant's
 * slug. The row keeps the tenant id.
 */
export function createWalletAudit(
	db: Db,
	// Read when a row is written, not here: the routes that build this run before every plugin is ready.
	app: Pick<FastifyInstance, "metrics">,
) {
	const tenantSlug = createTenantSlugLookup(db);
	return async (
		session: WalletAuditActor,
		walletAddress: string,
		action: string,
		outcome: "ok" | "refused",
		detail: Record<string, unknown> = {},
	): Promise<void> => {
		await db.insert(walletManagementLog).values({
			tenantId: session.tenantId,
			userId: session.userId,
			sessionId: session.sessionId,
			walletAddress,
			action,
			outcome,
			detail,
		});
		app.metrics.walletManagement.inc({
			action,
			outcome,
			tenant: (await tenantSlug(session.tenantId)) ?? UNKNOWN_TENANT_LABEL,
		});
	};
}

export type WalletAudit = ReturnType<typeof createWalletAudit>;
