import { and, desc, eq, sql } from "drizzle-orm";
import type { FastifyInstance, FastifyRequest } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import type { AppConfig } from "../config.js";
import type { Db } from "../db/index.js";
import {
	sponsorshipDecisions,
	sponsorshipSettlements,
	tenantSponsorship,
	tenantSponsorshipHistory,
} from "../db/schema.js";
import { ApiError } from "../errors.js";
import {
	cursorAt,
	nextCursorSchema,
	olderThanCursor,
	pageOf,
	pageQueryFields,
} from "../http/pagination.js";
import { requireIfMatch } from "../http/platform.js";
import { errorBodySchema, optionalChainQuerySchema } from "../http/schemas.js";
import { adminKeyHashOf, requireAdminTenantOf } from "../plugins/auth.js";
import { requireChainOf } from "../plugins/chain.js";
import { probeFailureCategory } from "../services/chain-verify.js";
import type { ChainRegistry } from "../services/chains.js";
import {
	type PaymasterReader,
	tenantIdToBytes16,
} from "../services/paymaster-contract.js";
import {
	ALLOWLIST_REMOVED_MESSAGE,
	checkWalletManagementCap,
	formatConfigIssues,
	namesRemovedAllowlist,
	REMOVED_ALLOWLIST_FIELD,
	type SponsorshipConfig,
	sponsorshipConfigSchema,
	withoutStoredAllowlist,
} from "../services/sponsorship-config.js";
import type { LedgerService } from "../services/sponsorship-ledger.js";
import { lockTenantRules } from "../services/sponsorship-rule-store.js";

/** A settings write whose `If-Match` names a version other than the stored one. */
class VersionMismatch extends ApiError {
	constructor(currentVersion: number) {
		super(
			412,
			"version-mismatch",
			`the settings are at version ${currentVersion}; read them again and retry`,
			{ currentVersion },
		);
		this.name = "VersionMismatch";
	}
}

/** Settings that do not validate, as sent or once merged with what is stored. */
class InvalidSettings extends ApiError {
	constructor(message: string, issues: { path: string; message: string }[]) {
		super(400, "validation", message, { issues });
		this.name = "InvalidSettings";
	}
}

/**
 * A tenant's own view of its sponsorship: the rules it controls, and the position it needs to be
 * able to reconcile against the chain.
 *
 * Two things are deliberately absent from this surface. **Balance** is not writable here because
 * it moves only through on-chain funding and spending — a tenant that could edit its balance
 * would be editing Giano's books rather than its own money. And the **fee** is not writable here
 * because it is Giano's to set; a tenant that could set its own fee would have no fee.
 *
 * Everything readable here is derived from chain events and carries the block height it was
 * computed at, so a tenant can reproduce the numbers independently rather than trusting our books.
 */
export default async function adminSponsorshipRoutes(
	instance: FastifyInstance,
	opts: {
		db: Db;
		config: AppConfig;
		ledger: LedgerService;
		registry: ChainRegistry;
	},
) {
	const app = instance.withTypeProvider<ZodTypeProvider>();
	// requireChain runs after requireAdmin: with one chain configured the parameter is
	// supplied automatically, so a self-hosted tenant never encounters the dimension (MC-53);
	// with several it is required, because a tenant's rules, balance and history are all
	// per chain (MC-66) and guessing which one was meant is exactly what MC-53 forbids.
	app.addHook("preHandler", app.requireAdmin);
	app.addHook("preHandler", app.requireChain);

	const { db, config, ledger } = opts;
	const walletManagementCapWei = config.SPONSORSHIP_WALLET_MANAGEMENT_CAP_WEI;

	const wei = z.string();
	const errorBody = errorBodySchema;
	const chainQuery = optionalChainQuerySchema;

	/**
	 * What a settings write asks for, built from the stored settings (without the `allowlist` an
	 * earlier release stored) under the tenant's lock: the new settings, or the 400 issues.
	 */
	type BuildSettings = (stored: Record<string, unknown>) =>
		| { ok: true; config: SponsorshipConfig }
		| {
				ok: false;
				message: string;
				issues: { path: string; message: string }[];
		  };

	/**
	 * Writes the new settings and appends them to the history, in one transaction under the tenant's
	 * lock (the one the rules API takes), taken first by every write: so a stale `If-Match` changes
	 * nothing and the settings are merged from what is stored now. A tenant with no settings is at
	 * version 0. No rule is read or changed: the contracts sponsored are the rules API's alone.
	 *
	 * An `allowlist` key an earlier release stored is carried over as it is, never recomputed and
	 * never returned: a replica of that release still reads it during a rolling deploy, and reads a
	 * missing key as an empty list (openspec refactoring-breaking-changes, design D3). A row this
	 * release creates has no such key, and neither has any history revision it writes.
	 *
	 * Returns what was stored. A refusal is thrown: a stale `If-Match` (412, with the current
	 * version), or settings that do not validate (400).
	 */
	async function writeConfig(
		tenantId: string,
		chainId: number,
		build: BuildSettings,
		keyHash: string | null,
		expectedVersion: number,
	): Promise<{ config: SponsorshipConfig; version: number }> {
		return db.transaction(async (tx) => {
			// The lock also serialises two first writes, where there is no row to lock yet.
			await lockTenantRules(tx, tenantId, chainId);
			const [current] = await tx
				.select({
					version: tenantSponsorship.version,
					config: tenantSponsorship.config,
				})
				.from(tenantSponsorship)
				.where(
					and(
						eq(tenantSponsorship.tenantId, tenantId),
						eq(tenantSponsorship.chainId, chainId),
					),
				);
			const currentVersion = current?.version ?? 0;
			if (currentVersion !== expectedVersion)
				throw new VersionMismatch(currentVersion);

			const built = build(
				(withoutStoredAllowlist(current?.config) as
					| Record<string, unknown>
					| undefined) ?? {},
			);
			if (!built.ok) throw new InvalidSettings(built.message, built.issues);
			const value = built.config;
			const leftover = (
				current?.config as Record<string, unknown> | null | undefined
			)?.[REMOVED_ALLOWLIST_FIELD];
			const storedValue =
				leftover === undefined
					? value
					: { ...value, [REMOVED_ALLOWLIST_FIELD]: leftover };

			await tx.insert(tenantSponsorshipHistory).values({
				tenantId,
				chainId,
				config: value,
				createdByKeyHash: keyHash,
			});
			const [written] = await tx
				.insert(tenantSponsorship)
				.values({
					tenantId,
					chainId,
					config: storedValue,
					updatedByKeyHash: keyHash,
					version: 1,
				})
				.onConflictDoUpdate({
					target: [tenantSponsorship.tenantId, tenantSponsorship.chainId],
					set: {
						config: storedValue,
						updatedAt: new Date(),
						updatedByKeyHash: keyHash,
						version: sql`${tenantSponsorship.version} + 1`,
					},
				})
				.returning({ version: tenantSponsorship.version });
			return { config: value, version: written.version };
		});
	}

	/** The `If-Match` version every settings write must carry: 428 when absent, 412 when not a version. */
	const expectedVersionOf = (request: FastifyRequest): number =>
		requireIfMatch(request, {
			required:
				'If-Match with the settings version is required: send the version GET /v1/admin/sponsorship returned ("0" when the tenant has no settings)',
			malformed: 'If-Match must carry the settings version, e.g. "3"',
		});

	/** Refuses a body that still names the removed `allowlist` field, pointing to the rules routes. */
	function refuseAllowlist(body: unknown): void {
		if (namesRemovedAllowlist(body))
			throw new InvalidSettings("sponsorship configuration is not valid", [
				{ path: REMOVED_ALLOWLIST_FIELD, message: ALLOWLIST_REMOVED_MESSAGE },
			]);
	}

	const writeResponses = {
		200: z.object({
			config: z.unknown(),
			updatedAt: z.string(),
			version: z.number(),
		}),
		412: z.object({
			error: z.string(),
			message: z.string(),
			currentVersion: z.number().optional(),
		}),
		428: errorBody,
		400: z.object({
			error: z.string(),
			message: z.string(),
			issues: z.array(z.object({ path: z.string(), message: z.string() })),
		}),
	};

	// ── Settings ───────────────────────────────────────────────────────────────

	app.get(
		"/v1/admin/sponsorship",
		{
			schema: {
				tags: ["admin"],
				summary: "Read this tenant's sponsorship settings",
				description:
					"The settings (enabled, caps, wallet management) of one chain, with their version, also sent as " +
					"ETag. The contracts sponsored are not here: they are rules (/v1/admin/sponsorship/rules).",
				security: [{ adminKey: [] }],
				querystring: chainQuery,
				response: {
					200: z.object({
						configured: z.boolean(),
						config: z.unknown(),
						updatedAt: z.string().nullable(),
						/** Send it back as `If-Match` on a write, so a concurrent edit is refused rather than lost. */
						version: z.number(),
						/** True when the stored value no longer validates — which means NO sponsorship, not permissive. */
						valid: z.boolean(),
						issues: z
							.array(z.object({ path: z.string(), message: z.string() }))
							.optional(),
					}),
				},
			},
		},
		async (request, reply) => {
			const tenant = requireAdminTenantOf(request);
			const chainId = requireChainOf(request).chainId;
			const [row] = await db
				.select({
					config: tenantSponsorship.config,
					updatedAt: tenantSponsorship.updatedAt,
					version: tenantSponsorship.version,
				})
				.from(tenantSponsorship)
				.where(
					and(
						eq(tenantSponsorship.tenantId, tenant.id),
						eq(tenantSponsorship.chainId, chainId),
					),
				);

			reply.header("etag", `"${row?.version ?? 0}"`);
			if (!row) {
				return {
					configured: false,
					config: { enabled: false },
					updatedAt: null,
					version: 0,
					valid: true,
				};
			}

			// An `allowlist` an earlier release stored is not part of the settings: not returned, and
			// not a reason to call them invalid.
			const stored = withoutStoredAllowlist(row.config);
			const parsed = sponsorshipConfigSchema.safeParse(stored);
			return {
				configured: true,
				config: stored,
				updatedAt: row.updatedAt.toISOString(),
				version: row.version,
				valid: parsed.success,
				...(parsed.success ? {} : { issues: formatConfigIssues(parsed.error) }),
			};
		},
	);

	app.put(
		"/v1/admin/sponsorship",
		{
			schema: {
				tags: ["admin"],
				summary: "Replace this tenant's sponsorship settings (for one chain)",
				description:
					"Replaces the settings (enabled, caps, wallet management), validated on write. Rejected with per-path " +
					"messages on any violation, so an invalid configuration is never stored and therefore never interpreted " +
					"permissively. Settings are per chain and never inherited from another chain (MC-67): enabling a new chain " +
					'is an explicit act. If-Match is required: send the version from GET ("3", or "0" for a tenant with no ' +
					"settings). A stale one is refused with 412, a write without it with 428. The contracts sponsored are rules " +
					"(/v1/admin/sponsorship/rules), which a settings write never changes: sending { enabled: false } stops " +
					"sponsorship and keeps the rules. A body with `allowlist` is refused with 400.",
				security: [{ adminKey: [] }],
				querystring: chainQuery,
				body: z.unknown(),
				response: writeResponses,
			},
		},
		async (request, reply) => {
			const tenant = requireAdminTenantOf(request);
			refuseAllowlist(request.body);
			const parsed = sponsorshipConfigSchema.safeParse(request.body);
			if (!parsed.success) {
				throw new InvalidSettings(
					"sponsorship configuration is not valid",
					formatConfigIssues(parsed.error),
				);
			}

			// Wallet management is platform-governed, so a tenant may lower its cap and never raise it.
			// Rejected rather than clamped: a tenant that asked for a cap and silently got a different
			// one has no way to discover that.
			const capIssues = checkWalletManagementCap(
				parsed.data,
				walletManagementCapWei,
			);
			if (capIssues.length > 0) {
				throw new InvalidSettings(
					"sponsorship configuration is not valid",
					capIssues,
				);
			}

			const expectedVersion = expectedVersionOf(request);
			const chain = requireChainOf(request);
			const written = await writeConfig(
				tenant.id,
				chain.chainId,
				() => ({ ok: true, config: parsed.data }),
				adminKeyHashOf(request),
				expectedVersion,
			);

			// The reservation statement joins against this row, so a tenant that has just enabled
			// sponsorship must have one — otherwise its first operation is refused for a reason that
			// looks nothing like "you have not funded a balance yet".
			if (chain.paymaster) {
				await ledger.ensureTenantRow({
					tenantId: tenant.id,
					chainId: chain.chainId,
					paymasterAddress: chain.paymaster.address,
				});
			}

			request.log.info(
				{
					sponsorship: "config-replaced",
					enabled: parsed.data.enabled,
					chainId: chain.chainId,
				},
				"sponsorship configuration updated",
			);
			return reply.header("etag", `"${written.version}"`).send({
				config: written.config,
				updatedAt: new Date().toISOString(),
				version: written.version,
			});
		},
	);

	app.patch(
		"/v1/admin/sponsorship",
		{
			schema: {
				tags: ["admin"],
				summary:
					"Update fields of this tenant's sponsorship settings (for one chain)",
				description:
					"Shallow field-level merge over the stored settings, then validated as a whole — so a partial " +
					"update cannot leave the settings in a state a full replace would have rejected. If-Match is " +
					"required and `allowlist` is refused, as on PUT.",
				security: [{ adminKey: [] }],
				querystring: chainQuery,
				body: z.record(z.string(), z.unknown()),
				response: writeResponses,
			},
		},
		async (request, reply) => {
			const tenant = requireAdminTenantOf(request);
			const chain = requireChainOf(request);
			const chainId = chain.chainId;
			refuseAllowlist(request.body);
			const expectedVersion = expectedVersionOf(request);
			// Merged with the settings as stored when the lock is held, never a copy read before.
			const written = await writeConfig(
				tenant.id,
				chainId,
				(stored) => {
					const parsed = sponsorshipConfigSchema.safeParse({
						...stored,
						...request.body,
					});
					if (!parsed.success)
						return {
							ok: false,
							message: "the merged sponsorship configuration is not valid",
							issues: formatConfigIssues(parsed.error),
						};
					const capIssues = checkWalletManagementCap(
						parsed.data,
						walletManagementCapWei,
					);
					if (capIssues.length > 0)
						return {
							ok: false,
							message: "the merged sponsorship configuration is not valid",
							issues: capIssues,
						};
					return { ok: true, config: parsed.data };
				},
				adminKeyHashOf(request),
				expectedVersion,
			);
			if (chain.paymaster) {
				await ledger.ensureTenantRow({
					tenantId: tenant.id,
					chainId,
					paymasterAddress: chain.paymaster.address,
				});
			}
			return reply.header("etag", `"${written.version}"`).send({
				config: written.config,
				updatedAt: new Date().toISOString(),
				version: written.version,
			});
		},
	);

	app.get(
		"/v1/admin/sponsorship/history",
		{
			schema: {
				tags: ["admin"],
				summary: "Who changed the sponsorship settings, and when",
				security: [{ adminKey: [] }],
				description:
					"Newest first, a page at a time: pass nextCursor back as cursor.",
				querystring: z.strictObject({
					...chainQuery.shape,
					...pageQueryFields({ max: 200, default: 50 }),
				}),
				response: {
					200: z.object({
						revisions: z.array(
							z.object({
								id: z.string(),
								config: z.unknown(),
								createdAt: z.string(),
								/** The admin key's hash, not the key: enough to tell two writers apart. */
								createdByKeyHash: z.string().nullable(),
							}),
						),
						nextCursor: nextCursorSchema,
					}),
				},
			},
		},
		async (request) => {
			const tenant = requireAdminTenantOf(request);
			const chainId = requireChainOf(request).chainId;
			const rows = await db
				.select({
					revision: tenantSponsorshipHistory,
					at: cursorAt(tenantSponsorshipHistory.createdAt),
				})
				.from(tenantSponsorshipHistory)
				.where(
					and(
						eq(tenantSponsorshipHistory.tenantId, tenant.id),
						eq(tenantSponsorshipHistory.chainId, chainId),
						olderThanCursor(
							tenantSponsorshipHistory.createdAt,
							tenantSponsorshipHistory.id,
							request.query.cursor,
						),
					),
				)
				.orderBy(
					desc(tenantSponsorshipHistory.createdAt),
					desc(tenantSponsorshipHistory.id),
				)
				.limit(request.query.limit + 1);
			const { page, nextCursor } = pageOf(rows, request.query.limit, (row) => ({
				at: row.at,
				key: row.revision.id,
			}));

			return {
				revisions: page.map(({ revision: row }) => ({
					id: row.id,
					// A revision an earlier release wrote still holds its `allowlist` mirror.
					config: withoutStoredAllowlist(row.config),
					createdAt: row.createdAt.toISOString(),
					createdByKeyHash: row.createdByKeyHash,
				})),
				nextCursor,
			};
		},
	);

	// ── Position ───────────────────────────────────────────────────────────────

	app.get(
		"/v1/admin/sponsorship/balance",
		{
			schema: {
				tags: ["admin"],
				summary: "This tenant's gas balance, reservations and where to fund",
				description:
					"Read live from the paymaster contract, with the block it was read at, so the figures can be " +
					"reproduced from the chain rather than taken on trust.",
				security: [{ adminKey: [] }],
				querystring: chainQuery,
				response: {
					200: z.object({
						paymasterAddress: z.string(),
						chainId: z.number(),
						registered: z.boolean(),
						enabled: z.boolean(),
						withdrawAddress: z.string().nullable(),
						balanceWei: wei,
						reservedWei: wei,
						availableWei: wei,
						deficitWei: wei,
						feeWei: wei,
						blockNumber: z.string(),
						/** The address to send funding to, and the call that attributes it to this tenant. */
						fundingInstructions: z.object({
							to: z.string(),
							call: z.string(),
							tenantId: z.string(),
						}),
					}),
					503: errorBody,
				},
			},
		},
		async (request) => {
			const tenant = requireAdminTenantOf(request);
			const chain = requireChainOf(request);
			const chainId = chain.chainId;
			const paymaster = chain.paymaster;
			if (!paymaster) {
				throw new ApiError(
					503,
					"sponsorship-disabled",
					`gas sponsorship is not enabled on chain ${chainId}`,
				);
			}

			const tenantId = tenantIdToBytes16(tenant.id);
			let onChain: Awaited<ReturnType<PaymasterReader["tenant"]>>;
			let blockNumber: bigint;
			try {
				[onChain, blockNumber] = await Promise.all([
					paymaster.tenant(tenantId),
					paymaster.blockNumber(),
				]);
			} catch (error) {
				// viem's message names the node's URL: the response gets a category, the log the error.
				request.log.warn(
					{ chainId, err: error },
					"the Tenant Balance read failed",
				);
				throw new ApiError(
					503,
					"chain-unreachable",
					`the chain's RPC failed (${probeFailureCategory(error)})`,
				);
			}

			// Reservations are ours; the balance is the chain's. Reading each from its own authority is
			// what keeps "available" honest — a cached balance could be stale, but it is never the
			// number a tenant is told.
			const view = await ledger.getBalanceView(tenant.id, chainId);
			const available = onChain.balanceWei - view.reservedWei;

			return {
				paymasterAddress: paymaster.address,
				chainId,
				registered: onChain.registered,
				enabled: onChain.enabled,
				withdrawAddress: onChain.registered ? onChain.withdrawAddress : null,
				balanceWei: onChain.balanceWei.toString(),
				reservedWei: view.reservedWei.toString(),
				availableWei: (available > 0n ? available : 0n).toString(),
				deficitWei: onChain.deficitWei.toString(),
				feeWei: onChain.feeWei.toString(),
				blockNumber: blockNumber.toString(),
				fundingInstructions: {
					to: paymaster.address,
					call: `depositFor(${tenantId})`,
					tenantId,
				},
			};
		},
	);

	app.get(
		"/v1/admin/sponsorship/spend",
		{
			schema: {
				tags: ["admin"],
				summary: "What this tenant has been charged, broken down",
				description:
					"One row per settled operation, with gas, Giano's fee and the overhead allowance kept separate — " +
					"each row traceable to a `Sponsored` event on chain. Newest first, a page at a time: pass " +
					"nextCursor back as cursor. The totals cover every settlement, not the page.",
				security: [{ adminKey: [] }],
				querystring: z.strictObject({
					...chainQuery.shape,
					...pageQueryFields({ max: 500, default: 100 }),
				}),
				response: {
					200: z.object({
						settlements: z.array(
							z.object({
								useropHash: z.string(),
								sender: z.string(),
								gasCostWei: wei,
								feeWei: wei,
								overheadWei: wei,
								totalWei: wei,
								success: z.boolean(),
								blockNumber: z.string(),
								observedAt: z.string(),
							}),
						),
						totals: z.object({
							gasCostWei: wei,
							feeWei: wei,
							overheadWei: wei,
							totalWei: wei,
							count: z.number(),
						}),
						nextCursor: nextCursorSchema,
					}),
				},
			},
		},
		async (request) => {
			const tenant = requireAdminTenantOf(request);
			const chainId = requireChainOf(request).chainId;
			// The table has no id: the operation hash, unique per chain, breaks a tie between
			// settlements observed at the same time.
			const rows = await db
				.select({
					settlement: sponsorshipSettlements,
					at: cursorAt(sponsorshipSettlements.observedAt),
				})
				.from(sponsorshipSettlements)
				.where(
					and(
						eq(sponsorshipSettlements.tenantId, tenant.id),
						eq(sponsorshipSettlements.chainId, chainId),
						olderThanCursor(
							sponsorshipSettlements.observedAt,
							sponsorshipSettlements.useropHash,
							request.query.cursor,
							"text",
						),
					),
				)
				.orderBy(
					desc(sponsorshipSettlements.observedAt),
					desc(sponsorshipSettlements.useropHash),
				)
				.limit(request.query.limit + 1);
			const { page, nextCursor } = pageOf(rows, request.query.limit, (row) => ({
				at: row.at,
				key: row.settlement.useropHash,
			}));

			// Totals over the tenant's whole history, not just this page: a page total would be a
			// number nobody could reconcile against anything.
			const [totals] = await db
				.select({
					gasCostWei: sql<string>`COALESCE(SUM(${sponsorshipSettlements.gasCostWei}), 0)::text`,
					feeWei: sql<string>`COALESCE(SUM(${sponsorshipSettlements.feeWei}), 0)::text`,
					overheadWei: sql<string>`COALESCE(SUM(${sponsorshipSettlements.overheadWei}), 0)::text`,
					totalWei: sql<string>`COALESCE(SUM(${sponsorshipSettlements.totalWei}), 0)::text`,
					count: sql<number>`COUNT(*)::int`,
				})
				.from(sponsorshipSettlements)
				.where(
					and(
						eq(sponsorshipSettlements.tenantId, tenant.id),
						eq(sponsorshipSettlements.chainId, chainId),
					),
				);

			return {
				settlements: page.map(({ settlement: row }) => ({
					useropHash: row.useropHash,
					sender: row.sender,
					gasCostWei: row.gasCostWei,
					feeWei: row.feeWei,
					overheadWei: row.overheadWei,
					totalWei: row.totalWei,
					success: row.success,
					blockNumber: row.blockNumber.toString(),
					observedAt: row.observedAt.toISOString(),
				})),
				totals,
				nextCursor,
			};
		},
	);

	app.get(
		"/v1/admin/sponsorship/decisions",
		{
			schema: {
				tags: ["admin"],
				summary:
					"Every sponsorship decision, allowed or refused, with the rule-by-rule results",
				description:
					"Includes the pre-approval checks that never became transactions — those are exactly the decisions a " +
					'user was shown, so they are what answers "why did my user see a refusal?". Newest first, a page ' +
					"at a time: pass nextCursor back as cursor.",
				security: [{ adminKey: [] }],
				querystring: z.strictObject({
					...chainQuery.shape,
					...pageQueryFields({ max: 500, default: 100 }),
					outcome: z.enum(["allowed", "refused"]).optional(),
				}),
				response: {
					200: z.object({
						decisions: z.array(
							z.object({
								id: z.string(),
								method: z.string(),
								sender: z.string(),
								outcome: z.string(),
								reason: z.string().nullable(),
								ruleResults: z.unknown(),
								/** The rules that allowed the operation's application calls. */
								ruleIds: z.array(z.string()),
								feeWei: wei.nullable(),
								createdAt: z.string(),
							}),
						),
						nextCursor: nextCursorSchema,
					}),
				},
			},
		},
		async (request) => {
			const tenant = requireAdminTenantOf(request);
			const chainId = requireChainOf(request).chainId;
			const conditions = [
				eq(sponsorshipDecisions.tenantId, tenant.id),
				eq(sponsorshipDecisions.chainId, chainId),
				olderThanCursor(
					sponsorshipDecisions.createdAt,
					sponsorshipDecisions.id,
					request.query.cursor,
				),
			];
			if (request.query.outcome)
				conditions.push(
					eq(sponsorshipDecisions.outcome, request.query.outcome),
				);

			const rows = await db
				.select({
					decision: sponsorshipDecisions,
					at: cursorAt(sponsorshipDecisions.createdAt),
				})
				.from(sponsorshipDecisions)
				.where(and(...conditions))
				.orderBy(
					desc(sponsorshipDecisions.createdAt),
					desc(sponsorshipDecisions.id),
				)
				.limit(request.query.limit + 1);
			const { page, nextCursor } = pageOf(rows, request.query.limit, (row) => ({
				at: row.at,
				key: row.decision.id,
			}));

			return {
				nextCursor,
				decisions: page.map(({ decision: row }) => ({
					id: row.id,
					method: row.method,
					sender: row.sender,
					outcome: row.outcome,
					reason: row.reason,
					ruleResults: row.ruleResults,
					ruleIds: row.ruleIds,
					feeWei: row.feeWei,
					createdAt: row.createdAt.toISOString(),
				})),
			};
		},
	);
}
