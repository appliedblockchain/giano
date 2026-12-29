import { and, eq, inArray, type SQL } from "drizzle-orm";
import type { Db, Tx } from "../db/index.js";
import { pendingAdditions } from "../db/schema.js";
import { insertWalletAudit } from "./wallet-audit.js";

/** Why open member invites were closed, as the audit trail records it. */
export type InviteCloseReason = "credential-removed" | "sessions-revoked";

/**
 * Declines the open and waiting member invites a scope reaches, inside one tenant (openspec
 * member-invites). Removing a passkey or revoking sessions is how a user evicts someone who held
 * their session; that person may have opened invites, which would otherwise stay usable for up to
 * the tenant's invite lifetime. Each closed invite is audited as cancelled, with the reason.
 * Returns how many were closed.
 */
export async function closeMemberInvites(
	executor: Db | Tx,
	tenantId: string,
	scope: SQL | undefined,
	reason: InviteCloseReason,
): Promise<number> {
	const closed = await executor
		.update(pendingAdditions)
		.set({ status: "declined" })
		.where(
			and(
				eq(pendingAdditions.tenantId, tenantId),
				eq(pendingAdditions.kind, "invite"),
				inArray(pendingAdditions.status, ["open", "filled"]),
				scope,
			),
		)
		.returning({
			id: pendingAdditions.id,
			userId: pendingAdditions.userId,
			walletAddress: pendingAdditions.walletAddress,
		});
	if (closed.length > 0) {
		// Not counted in the wallet-management metric: these rows never were.
		await insertWalletAudit(
			executor,
			closed.map((row) => ({
				tenantId,
				userId: row.userId,
				sessionId: null,
				walletAddress: row.walletAddress,
				action: "pending-cancelled",
				outcome: "ok" as const,
				detail: { pendingAdditionId: row.id, kind: "invite", reason },
			})),
		);
	}
	return closed.length;
}
