import { and, desc, eq, gt, inArray, isNull, lte, or, sql } from "drizzle-orm";
import type { Address, Hex } from "viem";
import type { Db, Tx } from "../db/index.js";
import {
	tenantSponsorshipRuleEvents,
	tenantSponsorshipRules,
} from "../db/schema.js";
import { ApiError } from "../errors.js";
import { cursorAt, olderThanCursor, pageOf } from "../http/pagination.js";
import type {
	RuleCreate,
	RulePatch,
	SponsorshipRule,
} from "./sponsorship-config.js";

/**
 * Reads and writes a tenant's sponsorship rules (openspec sponsorship-rules-api).
 *
 * A rule is active when it has no expiry, or its expiry is later than `now`. An expired rule is
 * treated as absent everywhere: evaluation, the cap and the default listing.
 */

type Executor = Pick<Db, "select">;

export type RuleRow = typeof tenantSponsorshipRules.$inferSelect;
type RuleAction = (typeof tenantSponsorshipRuleEvents.$inferInsert)["action"];

/** Why a rule write was refused. */
export type RuleWriteErrorCode =
	| "duplicate-contract"
	| "client-reference-conflict"
	| "rule-limit-reached";

/** A refused rule write: 409, with the rule in the way when there is one. */
export class RuleWriteError extends ApiError {
	declare readonly code: RuleWriteErrorCode;

	constructor(
		code: RuleWriteErrorCode,
		message: string,
		readonly rule?: RuleRow,
	) {
		super(409, code, message, rule ? { rule: ruleView(rule) } : {});
		this.name = "RuleWriteError";
	}
}

/** The condition "active at `now`" on a rules query. */
export function activeAt(now: Date) {
	return or(
		isNull(tenantSponsorshipRules.expiresAt),
		gt(tenantSponsorshipRules.expiresAt, now),
	);
}

/**
 * What evaluation needs: the tenant's active rules for the given contracts, and whether it has any
 * active rule at all. Reading only the operation's targets keeps evaluation independent of how
 * many rules a tenant has.
 */
export async function readActiveRules(
	db: Executor,
	args: {
		tenantId: string;
		chainId: number;
		contracts: readonly string[];
		now: Date;
	},
): Promise<{ rules: SponsorshipRule[]; hasActiveRules: boolean }> {
	const scope = and(
		eq(tenantSponsorshipRules.tenantId, args.tenantId),
		eq(tenantSponsorshipRules.chainId, args.chainId),
		activeAt(args.now),
	);
	const contracts = [...new Set(args.contracts.map((c) => c.toLowerCase()))];
	const [rows, [any]] = await Promise.all([
		contracts.length === 0
			? Promise.resolve([])
			: db
					.select({
						id: tenantSponsorshipRules.id,
						contract: tenantSponsorshipRules.contract,
						functions: tenantSponsorshipRules.functions,
					})
					.from(tenantSponsorshipRules)
					.where(
						and(scope, inArray(tenantSponsorshipRules.contract, contracts)),
					),
		db
			.select({ id: tenantSponsorshipRules.id })
			.from(tenantSponsorshipRules)
			.where(scope)
			.limit(1),
	]);
	return {
		rules: rows.map((row) => ({
			id: row.id,
			contract: row.contract as Address,
			functions: row.functions === "all" ? "all" : (row.functions as Hex[]),
		})),
		hasActiveRules: any !== undefined,
	};
}

/**
 * Serialises rule writes of one tenant on one chain, until the transaction ends. Writes of other
 * tenants do not wait. This is what makes the cap and the client-reference lookup hold under
 * concurrent requests (design D4).
 */
export async function lockTenantRules(
	tx: Tx,
	tenantId: string,
	chainId: number,
): Promise<void> {
	await tx.execute(
		sql`SELECT pg_advisory_xact_lock(hashtextextended(${`sponsorship-rules:${tenantId}:${chainId}`}, 0))`,
	);
}

/** The rule as an API response and an event record show it. */
export function ruleView(row: RuleRow) {
	return {
		id: row.id,
		contract: row.contract as Address,
		functions: row.functions,
		clientReference: row.clientReference,
		expiresAt: row.expiresAt?.toISOString() ?? null,
		createdAt: row.createdAt.toISOString(),
		updatedAt: row.updatedAt.toISOString(),
	};
}

export async function recordRuleEvent(
	tx: Tx,
	row: RuleRow,
	action: RuleAction,
	keyHash: string | null,
): Promise<void> {
	await tx.insert(tenantSponsorshipRuleEvents).values({
		tenantId: row.tenantId,
		chainId: row.chainId,
		ruleId: row.id,
		action,
		rule: ruleView(row),
		createdByKeyHash: keyHash,
	});
}

/** The number of active rules a tenant has on a chain. */
export async function countActiveRules(
	tx: Tx,
	tenantId: string,
	chainId: number,
	now: Date,
): Promise<number> {
	const [row] = await tx
		.select({ count: sql<number>`count(*)::int` })
		.from(tenantSponsorshipRules)
		.where(
			and(
				eq(tenantSponsorshipRules.tenantId, tenantId),
				eq(tenantSponsorshipRules.chainId, chainId),
				activeAt(now),
			),
		);
	return row?.count ?? 0;
}

function sameFunctions(a: "all" | string[], b: "all" | string[]): boolean {
	if (a === "all" || b === "all") return a === b;
	const left = new Set(a.map((x) => x.toLowerCase()));
	const right = new Set(b.map((x) => x.toLowerCase()));
	return left.size === right.size && [...left].every((x) => right.has(x));
}

/**
 * Removes expired rules of a tenant on a chain, at most `limit` of them, recording each removal
 * (design D3).
 */
export async function removeExpiredRules(
	tx: Tx,
	args: { tenantId: string; chainId: number; now: Date; limit: number },
): Promise<void> {
	const expired = await tx
		.select({ id: tenantSponsorshipRules.id })
		.from(tenantSponsorshipRules)
		.where(
			and(
				eq(tenantSponsorshipRules.tenantId, args.tenantId),
				eq(tenantSponsorshipRules.chainId, args.chainId),
				lte(tenantSponsorshipRules.expiresAt, args.now),
			),
		)
		.limit(args.limit);
	if (expired.length === 0) return;
	const removed = await tx
		.delete(tenantSponsorshipRules)
		.where(
			inArray(
				tenantSponsorshipRules.id,
				expired.map((row) => row.id),
			),
		)
		.returning();
	for (const row of removed)
		await recordRuleEvent(tx, row, "expired-removed", null);
}

// ── the rules API ─────────────────────────────────────────────────────────────

/** How many expired rules one write removes, besides an expired rule for its own contract. */
const EXPIRED_REMOVAL_BATCH = 500;

type Scope = { tenantId: string; chainId: number };

function inScope({ tenantId, chainId }: Scope) {
	return and(
		eq(tenantSponsorshipRules.tenantId, tenantId),
		eq(tenantSponsorshipRules.chainId, chainId),
	);
}

function isActive(row: Pick<RuleRow, "expiresAt">, now: Date): boolean {
	return row.expiresAt === null || row.expiresAt > now;
}

/** True when a create repeats the rule it would have made: same contract, functions and expiry. */
function sameRule(row: RuleRow, input: RuleCreate): boolean {
	return (
		row.contract === input.contract.toLowerCase() &&
		sameFunctions(row.functions, input.functions) &&
		(row.expiresAt?.getTime() ?? null) === (input.expiresAt?.getTime() ?? null)
	);
}

/**
 * Creates one rule (design D2 to D5). A create that repeats a client reference returns the rule
 * that reference already names instead of adding one, when it describes the same rule.
 */
export async function createRule(
	db: Db,
	args: Scope & {
		input: RuleCreate;
		keyHash: string | null;
		now: Date;
		maxRules: number;
	},
): Promise<{ created: boolean; rule: RuleRow }> {
	const { tenantId, chainId, input, keyHash, now } = args;
	const contract = input.contract.toLowerCase();
	return db.transaction(async (tx) => {
		await lockTenantRules(tx, tenantId, chainId);

		if (input.clientReference !== undefined) {
			const [named] = await tx
				.select()
				.from(tenantSponsorshipRules)
				.where(
					and(
						inScope(args),
						eq(tenantSponsorshipRules.clientReference, input.clientReference),
					),
				);
			// An expired rule is absent (design D3): its reference is free again.
			if (named && !isActive(named, now)) {
				await tx
					.delete(tenantSponsorshipRules)
					.where(eq(tenantSponsorshipRules.id, named.id));
				await recordRuleEvent(tx, named, "expired-removed", null);
			} else if (named) {
				if (sameRule(named, input)) return { created: false, rule: named };
				throw new RuleWriteError(
					"client-reference-conflict",
					`the client reference ${input.clientReference} already names a different rule (${named.id})`,
					named,
				);
			}
		}

		// An expired rule for this contract must not block the new one, whatever the batch size.
		const [sameContract] = await tx
			.select()
			.from(tenantSponsorshipRules)
			.where(and(inScope(args), eq(tenantSponsorshipRules.contract, contract)));
		if (sameContract && isActive(sameContract, now))
			throw new RuleWriteError(
				"duplicate-contract",
				`${contract} already has an active rule (${sameContract.id}); change that rule instead`,
				sameContract,
			);
		if (sameContract) {
			await tx
				.delete(tenantSponsorshipRules)
				.where(eq(tenantSponsorshipRules.id, sameContract.id));
			await recordRuleEvent(tx, sameContract, "expired-removed", null);
		}
		await removeExpiredRules(tx, {
			tenantId,
			chainId,
			now,
			limit: EXPIRED_REMOVAL_BATCH,
		});

		if ((await countActiveRules(tx, tenantId, chainId, now)) >= args.maxRules)
			throw new RuleWriteError(
				"rule-limit-reached",
				`this tenant already has ${args.maxRules} active rules on this chain, the limit; remove or expire some first`,
			);

		const [rule] = await tx
			.insert(tenantSponsorshipRules)
			.values({
				tenantId,
				chainId,
				contract,
				functions: input.functions,
				clientReference: input.clientReference ?? null,
				expiresAt: input.expiresAt ?? null,
				createdByKeyHash: keyHash,
				updatedByKeyHash: keyHash,
			})
			.returning();
		await recordRuleEvent(tx, rule, "created", keyHash);
		return { created: true, rule };
	});
}

/** Lists rules newest first, a page at a time. Expired rules only with `includeExpired`. */
export async function listRules(
	db: Db,
	args: Scope & {
		now: Date;
		contract?: string;
		clientReference?: string;
		includeExpired: boolean;
		limit: number;
		cursor?: string;
	},
): Promise<{ rules: RuleRow[]; nextCursor: string | null }> {
	const conditions = [inScope(args)];
	if (!args.includeExpired) conditions.push(activeAt(args.now));
	if (args.contract)
		conditions.push(
			eq(tenantSponsorshipRules.contract, args.contract.toLowerCase()),
		);
	if (args.clientReference)
		conditions.push(
			eq(tenantSponsorshipRules.clientReference, args.clientReference),
		);
	const older = olderThanCursor(
		tenantSponsorshipRules.createdAt,
		tenantSponsorshipRules.id,
		args.cursor,
	);
	if (older) conditions.push(older);
	const rows = await db
		.select({
			rule: tenantSponsorshipRules,
			at: cursorAt(tenantSponsorshipRules.createdAt),
		})
		.from(tenantSponsorshipRules)
		.where(and(...conditions))
		.orderBy(
			desc(tenantSponsorshipRules.createdAt),
			desc(tenantSponsorshipRules.id),
		)
		.limit(args.limit + 1);
	const { page, nextCursor } = pageOf(rows, args.limit, (row) => ({
		at: row.at,
		key: row.rule.id,
	}));
	return { rules: page.map((row) => row.rule), nextCursor };
}

export async function getRule(
	db: Db,
	args: Scope & { id: string },
): Promise<RuleRow | undefined> {
	const [row] = await db
		.select()
		.from(tenantSponsorshipRules)
		.where(and(inScope(args), eq(tenantSponsorshipRules.id, args.id)));
	return row;
}

/**
 * Changes a rule's functions or expiry. A patch that makes an expired rule active again counts
 * toward the cap. Returns undefined when the tenant has no such rule on this chain.
 */
export async function patchRule(
	db: Db,
	args: Scope & {
		id: string;
		patch: RulePatch;
		keyHash: string | null;
		now: Date;
		maxRules: number;
	},
): Promise<RuleRow | undefined> {
	const { tenantId, chainId, patch, keyHash, now } = args;
	return db.transaction(async (tx) => {
		await lockTenantRules(tx, tenantId, chainId);
		const [row] = await tx
			.select()
			.from(tenantSponsorshipRules)
			.where(and(inScope(args), eq(tenantSponsorshipRules.id, args.id)));
		if (!row) return undefined;

		const expiresAt =
			patch.expiresAt === undefined ? row.expiresAt : patch.expiresAt;
		if (
			!isActive(row, now) &&
			isActive({ expiresAt }, now) &&
			(await countActiveRules(tx, tenantId, chainId, now)) >= args.maxRules
		)
			throw new RuleWriteError(
				"rule-limit-reached",
				`this tenant already has ${args.maxRules} active rules on this chain, the limit`,
			);

		const [updated] = await tx
			.update(tenantSponsorshipRules)
			.set({
				functions: patch.functions ?? row.functions,
				expiresAt,
				updatedAt: now,
				updatedByKeyHash: keyHash,
			})
			.where(eq(tenantSponsorshipRules.id, row.id))
			.returning();
		await recordRuleEvent(tx, updated, "updated", keyHash);
		return updated;
	});
}

/** Removes a rule. Returns false when the tenant has no such rule on this chain. */
export async function deleteRule(
	db: Db,
	args: Scope & { id: string; keyHash: string | null },
): Promise<boolean> {
	return db.transaction(async (tx) => {
		await lockTenantRules(tx, args.tenantId, args.chainId);
		const [removed] = await tx
			.delete(tenantSponsorshipRules)
			.where(and(inScope(args), eq(tenantSponsorshipRules.id, args.id)))
			.returning();
		if (!removed) return false;
		await recordRuleEvent(tx, removed, "deleted", args.keyHash);
		return true;
	});
}

export type RuleEventRow = typeof tenantSponsorshipRuleEvents.$inferSelect;

/** Rule events newest first, a page at a time. */
export async function listRuleEvents(
	db: Db,
	args: Scope & { limit: number; cursor?: string },
): Promise<{ events: RuleEventRow[]; nextCursor: string | null }> {
	const conditions = [
		eq(tenantSponsorshipRuleEvents.tenantId, args.tenantId),
		eq(tenantSponsorshipRuleEvents.chainId, args.chainId),
	];
	const older = olderThanCursor(
		tenantSponsorshipRuleEvents.createdAt,
		tenantSponsorshipRuleEvents.id,
		args.cursor,
	);
	if (older) conditions.push(older);
	const rows = await db
		.select({
			event: tenantSponsorshipRuleEvents,
			at: cursorAt(tenantSponsorshipRuleEvents.createdAt),
		})
		.from(tenantSponsorshipRuleEvents)
		.where(and(...conditions))
		.orderBy(
			desc(tenantSponsorshipRuleEvents.createdAt),
			desc(tenantSponsorshipRuleEvents.id),
		)
		.limit(args.limit + 1);
	const { page, nextCursor } = pageOf(rows, args.limit, (row) => ({
		at: row.at,
		key: row.event.id,
	}));
	return { events: page.map((row) => row.event), nextCursor };
}
