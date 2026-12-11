import { and, eq, lt, or, sql } from "drizzle-orm";
import type { Db } from "../db/index.js";
import { platformAdminChallenges, walletImports } from "../db/schema.js";
import { expireIfDue } from "../routes/wallet-imports.js";
import { createChallengeService } from "./challenges.js";

/** How often the sweep runs. Rows it removes are already a day past their expiry. */
export const HOUSEKEEPING_INTERVAL_MS = 60 * 60 * 1000;

/**
 * Drops ceremony and platform admin sign-in challenges that expired more than a day ago. Every replica
 * may run it: the deletes are idempotent, and a challenge that old can no longer be consumed.
 * The day of slack keeps a just-expired row around for anyone reading the logs of a failed attempt.
 */
export async function pruneExpiredChallenges(db: Db): Promise<void> {
	// the TTL is irrelevant to prune(), which only deletes
	await createChallengeService(db, 0).prune();
	await db
		.delete(platformAdminChallenges)
		.where(
			lt(platformAdminChallenges.expiresAt, sql`now() - interval '1 day'`),
		);
}

/**
 * Marks wallet imports whose deadline passed as expired, and audits each: an open slot past its
 * expiry, or a filled one past its completion window. Claim, fill and complete also expire a slot
 * when they meet it, so this sweep only makes sure a slot nobody touches again is recorded as
 * expired. Idempotent: a slot already expired is skipped. It changes only the status and deletes
 * nothing: an expired slot that was filled keeps its key and can still be completed.
 */
export async function expireWalletImports(
	db: Db,
	now = new Date(),
): Promise<number> {
	const due = await db
		.select()
		.from(walletImports)
		.where(
			or(
				and(eq(walletImports.status, "open"), lt(walletImports.expiresAt, now)),
				and(
					eq(walletImports.status, "filled"),
					lt(walletImports.completableUntil, now),
				),
			),
		);
	for (const slot of due) await expireIfDue(db, slot, now);
	return due.length;
}
