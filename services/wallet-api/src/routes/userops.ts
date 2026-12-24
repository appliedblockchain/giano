import { and, eq } from "drizzle-orm";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import type { Db } from "../db/index.js";
import { useropLog } from "../db/schema.js";
import { errorBodySchema } from "../http/schemas.js";
import { requireSessionOf } from "../plugins/auth.js";
import { requireChainOf } from "../plugins/chain.js";
import { ApiError } from "../plugins/error-handler.js";
import { rpcUserOpSchema } from "../schemas/userop.js";
import type { ChainRegistry } from "../services/chains.js";
import type { PolicyRuleResult } from "../services/userop-policy.js";
import {
	forCaller,
	SEND_OUTCOME_UNKNOWN,
	type UseropRelay,
} from "../services/userop-relay.js";

export default async function useropRoutes(
	instance: FastifyInstance,
	opts: {
		db: Db;
		registry: ChainRegistry;
		relay: UseropRelay;
		receiptRatePerMinute: number;
	},
) {
	const app = instance.withTypeProvider<ZodTypeProvider>();
	// request.tenant is backfilled from the session by requireSession, so no tenant
	// service is needed here — the merged policy reads straight off the request.
	const { db, registry, relay, receiptRatePerMinute } = opts;

	const relayLimit = async (request: FastifyRequest, reply: FastifyReply) => {
		const session = request.session;
		if (!session || !request.chain) return; // requireSession/requireChain already replied
		const slot = relay.takeRelaySlot({
			session,
			tenant: request.tenant,
			chain: request.chain,
		});
		if (!slot.ok) {
			return reply.code(429).send({
				error: "rate-limited",
				message: `tenant relay limit of ${slot.max}/minute exceeded`,
			});
		}
	};

	app.post(
		"/v1/userops",
		{
			// requireChain BEFORE the rate limit: an unserved chain is refused without consuming
			// any of the tenant's window.
			preHandler: [app.requireSession, app.requireChain, relayLimit],
			schema: {
				tags: ["userops"],
				security: [{ session: [] }],
				body: z.object({
					userOperation: rpcUserOpSchema,
					/**
					 * The chain to submit to. Required when the deployment serves several chains;
					 * optional when it serves one, where it must then match (MC-53). Validated against
					 * the closed configured registry before any work happens (MC-51, MC-52).
					 */
					chainId: z.number().int().positive().optional(),
				}),
				response: {
					200: z.object({
						userOperationHash: z.string(),
						duplicate: z.boolean().optional(),
					}),
					400: z.object({
						error: z.string(),
						message: z.string(),
						servedChainIds: z.array(z.number()).optional(),
					}),
					403: z.object({
						error: z.string(),
						message: z.string(),
						policy: z.array(
							z.object({
								rule: z.string(),
								passed: z.boolean(),
								detail: z.string().optional(),
							}),
						),
					}),
					429: errorBodySchema,
					503: errorBodySchema,
					/**
					 * The bundler did not confirm the send in time (G37). The operation may still be
					 * included: poll the receipt or the status route with `userOperationHash`.
					 */
					504: z.object({
						error: z.string(),
						message: z.string(),
						userOperationHash: z.string().optional(),
					}),
				},
			},
		},
		async (request, reply) => {
			const outcome = await relay.relay(
				{
					session: requireSessionOf(request),
					tenant: request.tenant,
					chain: requireChainOf(request),
					log: request.log,
				},
				request.body.userOperation,
			);
			switch (outcome.kind) {
				case "rejected":
					return reply.code(403).send({
						error: "policy-rejected",
						message: outcome.reason,
						policy: outcome.policy,
					});
				case "conflict":
					throw new ApiError(
						409,
						"duplicate",
						"user operation was already submitted",
					);
				case "submitted":
					return outcome.duplicate
						? { userOperationHash: outcome.userOperationHash, duplicate: true }
						: { userOperationHash: outcome.userOperationHash };
				case "unknown":
					return reply.code(504).send({
						error: "send-outcome-unknown",
						message: SEND_OUTCOME_UNKNOWN,
						userOperationHash: outcome.userOperationHash,
					});
			}
		},
	);

	app.get(
		"/v1/userops/:hash",
		{
			preHandler: app.requireSession,
			schema: {
				tags: ["userops"],
				security: [{ session: [] }],
				params: z.object({ hash: z.string().regex(/^0x[0-9a-fA-F]{64}$/) }),
				response: {
					200: z.object({
						userOperationHash: z.string(),
						chainId: z.number(),
						sender: z.string(),
						status: z.enum(["accepted", "rejected", "submitted", "failed"]),
						policyResults: z.array(
							z.object({
								rule: z.string(),
								passed: z.boolean(),
								detail: z.string().optional(),
							}),
						),
						rejectReason: z.string().nullable(),
						createdAt: z.string(),
					}),
				},
			},
		},
		async (request) => {
			const row = await db.query.useropLog.findFirst({
				where: eq(useropLog.useropHash, request.params.hash),
			});
			if (
				!row ||
				row.userId !== requireSessionOf(request).userId ||
				row.tenantId !== requireSessionOf(request).tenantId
			) {
				throw new ApiError(404, "not-found", "user operation not found");
			}
			let status = row.status;
			// An `accepted` row was never confirmed by the bundler: a send whose outcome is unknown
			// (G37), or one still in flight. Once the bundler finds it on chain it was submitted.
			// Where the RPC hides transaction calldata (Silent Data), giano-bundler answers
			// `eth_getUserOperationByHash` with null even for a mined operation; its receipt, read from
			// the EntryPoint's logs, is still there.
			if (status === "accepted") {
				const chain = registry.tryGet(row.chainId);
				try {
					const found =
						chain &&
						((await chain.bundler.getUserOperationByHash(row.useropHash)) ??
							(await chain.bundler.getUserOperationReceipt(row.useropHash)));
					if (found) {
						await db
							.update(useropLog)
							.set({ status: "submitted" })
							.where(
								and(eq(useropLog.id, row.id), eq(useropLog.status, "accepted")),
							);
						status = "submitted";
					}
				} catch (error) {
					// The stored status is still a true answer: not yet confirmed.
					request.log.warn(
						{ err: error, useropHash: row.useropHash },
						"userop status: could not ask the bundler about an unconfirmed operation",
					);
				}
			}
			// The audit row keeps the full detail; the caller gets what forCaller lets through.
			const results = (row.policyResults ?? []) as PolicyRuleResult[];
			const shown =
				row.status === "rejected" && results.some((r) => !r.passed)
					? forCaller(results)
					: { policy: results, reason: row.rejectReason };
			return {
				userOperationHash: row.useropHash,
				chainId: row.chainId,
				sender: row.sender,
				status,
				policyResults: shown.policy as never,
				rejectReason: shown.reason,
				createdAt: row.createdAt.toISOString(),
			};
		},
	);

	/**
	 * Public, read-only receipt lookup (on-chain public data). Deliberately tenant-free
	 * and unauthenticated (D3.7): the receipt is public chain state, and thin-SDK dApps
	 * await inclusion here without ever needing a bundler URL of their own (P3.4).
	 * Because anyone can call it, it is rate-limited per client IP and only reaches the
	 * bundler for operations this deployment relayed.
	 */
	app.get(
		"/v1/userops/:hash/receipt",
		{
			config: {
				rateLimit: {
					max: receiptRatePerMinute,
					timeWindow: "1 minute",
					keyGenerator: (request: FastifyRequest) => `receipt:${request.ip}`,
				},
			},
			schema: {
				tags: ["userops"],
				params: z.object({ hash: z.string().regex(/^0x[0-9a-fA-F]{64}$/) }),
				response: {
					200: z.object({
						receipt: z.unknown().nullable(),
						// The chain the operation went to, from its logged row: present whenever this
						// deployment relayed the operation, receipt or not. A client bound to one chain
						// reports the operation's own chain with it instead of assuming its own.
						chainId: z.number().int().positive().optional(),
					}),
				},
			},
		},
		async (request) => {
			// No chainId parameter: the operation hash commits to the chain, and userop_log
			// records it (MC-59) — so the chain is resolved from the logged row and the SDK's
			// receipt polling keeps working untouched (§9.3). An op this deployment never relayed
			// is unknown: answering it would let any caller turn random hashes into bundler calls.
			// userop_log stores the server-computed hash in lowercase, and the text comparison is
			// case-sensitive, so any hex casing the schema accepts is folded to that form first.
			const hash = request.params.hash.toLowerCase();
			const row = await db.query.useropLog.findFirst({
				where: eq(useropLog.useropHash, hash),
			});
			if (!row) return { receipt: null };
			const chain = registry.tryGet(row.chainId);
			if (!chain) return { receipt: null, chainId: row.chainId };
			const receipt = await chain.bundler.getUserOperationReceipt(hash);
			return { receipt, chainId: row.chainId };
		},
	);
}
