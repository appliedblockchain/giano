import { and, eq, gt, or } from "drizzle-orm";
import type { Db } from "../db/index.js";
import { walletImports } from "../db/schema.js";
import { ApiError } from "../plugins/error-handler.js";
import type { Tx } from "./tenants.js";

/**
 * Whether the tenant's user has a wallet import in progress: a slot still open, or filled and still
 * inside its completion window. While one is, the user's passkey is the one the import deposited,
 * so registration must not give them another wallet: completion would then be refused with
 * `import-user-has-credential` after the account's owner signed the irreversible upgrade.
 * TEMPORARY, like the rest of the wallet import (openspec/changes/remove-wallet-import).
 */
export async function importInProgress(
	db: Db | Tx,
	tenantId: string,
	externalId: string,
	now = new Date(),
): Promise<boolean> {
	const [row] = await db
		.select({ id: walletImports.id })
		.from(walletImports)
		.where(
			and(
				eq(walletImports.tenantId, tenantId),
				eq(walletImports.externalId, externalId),
				or(
					and(
						eq(walletImports.status, "open"),
						gt(walletImports.expiresAt, now),
					),
					and(
						eq(walletImports.status, "filled"),
						gt(walletImports.completableUntil, now),
					),
				),
			),
		)
		.limit(1);
	return !!row;
}

/** The refusal registration answers with while the user has a wallet import in progress. */
export const importInProgressRefusal = () =>
	new ApiError(
		409,
		"import-in-progress",
		"this user's wallet is being moved to Giano — finish the move in the app that started it before connecting",
	);
