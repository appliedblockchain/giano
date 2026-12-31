import { and, eq } from "drizzle-orm";
import type { FastifyBaseLogger, FastifyInstance } from "fastify";
import type { Address, Hex } from "viem";
import { getUserOperationHash } from "viem/account-abstraction";
import { z } from "zod";
import type { AppConfig } from "../config.js";
import type { Db } from "../db/index.js";
import { sponsorshipDecisions, useropLog } from "../db/schema.js";
import { BundlerRpcError } from "./bundler.js";
import type { ChainPolicyService } from "./chain-policy.js";
import type { ChainServices } from "./chains.js";
import { createRateWindows, MAX_USER_WINDOWS } from "./rate-window.js";
import type { SessionContext } from "./sessions.js";
import { mergePolicy, type Tenant, tenantRelayRateLimit } from "./tenants.js";
import { UpstreamLimitError } from "./upstream-fetch.js";
import { evaluatePolicy, type PolicyRuleResult } from "./userop-policy.js";

const hexData = z.string().regex(/^0x[0-9a-fA-F]*$/) as z.ZodType<Hex>;
const hexQuantity = z.string().regex(/^0x[0-9a-fA-F]+$/) as z.ZodType<Hex>;
const address = z.string().regex(/^0x[0-9a-fA-F]{40}$/) as z.ZodType<Address>;
/**
 * EntryPoint v0.9 treats initCode whose first two bytes are 0x7702 as an EIP-7702 authorization
 * rather than a factory call. Giano accounts are factory-deployed, so such a factory is refused.
 */
const factoryAddress = address.refine(
	(value) => !value.toLowerCase().startsWith("0x7702"),
	"EIP-7702 operations are not supported (factory starts with 0x7702)",
) as z.ZodType<Address>;

/**
 * EntryPoint v0.9 user operation in JSON-RPC (hex) encoding. The EntryPoint address
 * is NEVER taken from the request — the server submits against its configured one.
 * (The old demo trusted `signedUserOp.account.entryPoint.address` — that hole is closed.)
 */
export const rpcUserOpSchema = z
	.object({
		sender: address,
		// Giano uses factory-deployed passkey accounts and its existing sponsorship envelope.
		authorization: z.never().optional(),
		eip7702Auth: z.never().optional(),
		paymasterSignature: z.never().optional(),
		nonce: hexQuantity,
		callData: hexData,
		callGasLimit: hexQuantity,
		verificationGasLimit: hexQuantity,
		preVerificationGas: hexQuantity,
		maxFeePerGas: hexQuantity,
		maxPriorityFeePerGas: hexQuantity,
		signature: hexData,
		factory: factoryAddress.optional(),
		factoryData: hexData.optional(),
		paymaster: address.optional(),
		paymasterVerificationGasLimit: hexQuantity.optional(),
		paymasterPostOpGasLimit: hexQuantity.optional(),
		paymasterData: hexData.optional(),
	})
	.strip();

export type RpcUserOp = z.infer<typeof rpcUserOpSchema>;

function toBigIntUserOp(op: RpcUserOp) {
	return {
		sender: op.sender,
		nonce: BigInt(op.nonce),
		callData: op.callData,
		callGasLimit: BigInt(op.callGasLimit),
		verificationGasLimit: BigInt(op.verificationGasLimit),
		preVerificationGas: BigInt(op.preVerificationGas),
		maxFeePerGas: BigInt(op.maxFeePerGas),
		maxPriorityFeePerGas: BigInt(op.maxPriorityFeePerGas),
		signature: op.signature,
		...(op.factory
			? { factory: op.factory, factoryData: op.factoryData ?? "0x" }
			: {}),
		...(op.paymaster
			? {
					paymaster: op.paymaster,
					paymasterData: op.paymasterData ?? "0x",
					paymasterVerificationGasLimit: BigInt(
						op.paymasterVerificationGasLimit ?? "0x0",
					),
					paymasterPostOpGasLimit: BigInt(op.paymasterPostOpGasLimit ?? "0x0"),
				}
			: {}),
	};
}

/** What a caller is told when the send's outcome is unknown. Both relay doors use it. */
export const SEND_OUTCOME_UNKNOWN =
	"the bundler did not confirm the submission; the operation may still be included, so poll its receipt before you send it again";

export type RelayOutcome =
	| { kind: "submitted"; userOperationHash: Hex; duplicate?: true }
	| { kind: "rejected"; reason: string; policy: PolicyRuleResult[] }
	/** The hash is already logged for someone else — never say more than that (V9). */
	| { kind: "conflict" }
	/**
	 * The bundler gave no usable answer to the send (G37): a time or size limit, a transport error,
	 * or a non-2xx HTTP status. It may still hold the operation and land it, so this is not a
	 * failure: the row stays `accepted` until the status route sees it on chain. The caller gets
	 * the hash to poll.
	 */
	| { kind: "unknown"; userOperationHash: Hex };

/** What a submission over a relay window is told: whose limit it was. */
export const relayLimitMessage = (slot: {
	max: number;
	scope: "user" | "tenant";
}) =>
	slot.scope === "user"
		? `relay limit of ${slot.max}/minute per user exceeded`
		: `tenant relay limit of ${slot.max}/minute exceeded`;

export type RelayCaller = {
	session: SessionContext;
	tenant: Tenant | null;
	chain: ChainServices;
	log: FastifyBaseLogger;
};

export type UseropRelayOptions = {
	db: Db;
	config: AppConfig;
	/** Each chain's relay policy: stored, seeded, overridden by GIANO_CHAINS and USEROP_* (chain-policy.ts). */
	chainPolicies: Pick<ChainPolicyService, "resolveFor">;
	metrics: FastifyInstance["metrics"];
};

/**
 * What a caller is told about a failed configuration rule. The full detail names env vars,
 * GIANO_CHAINS paths, console steps and the tenant's stored-policy validation errors: deployment
 * internals the wallet's user can do nothing with. It stays in the server log and the audit row.
 */
const CALLER_DETAIL: Record<string, string> = {
	"chain-policy":
		"this chain's relay policy is not usable, so its operations are refused. The operator has been told",
	"tenant-policy":
		"this application's relay policy is not usable, so its operations are refused. Its team needs to fix it",
};

/** The policy results and reason as the caller sees them: configuration details replaced. */
export function forCaller(results: PolicyRuleResult[]): {
	reason: string;
	policy: PolicyRuleResult[];
} {
	const policy = results.map((result) =>
		!result.passed && result.rule in CALLER_DETAIL
			? { ...result, detail: CALLER_DETAIL[result.rule] }
			: result,
	);
	const first = policy.find((result) => !result.passed);
	if (!first)
		throw new Error("a refused policy decision carries no failed rule");
	return { reason: `${first.rule}: ${first.detail}`, policy };
}

/** How often a chain's relay policy problem is logged at error level while operations hit it. */
const CHAIN_POLICY_LOG_INTERVAL_MS = 5 * 60_000;

/**
 * The relay pipeline — policy, audit log, idempotency, submission — shared by the REST
 * endpoint (`POST /v1/userops`) and the JSON-RPC bundler facade (`POST /v1/bundler`). One
 * implementation, so an operation cannot reach the bundler with fewer checks through one
 * door than through the other.
 */
export function createUseropRelay({
	db,
	config,
	chainPolicies,
	metrics,
}: UseropRelayOptions) {
	/**
	 * Policy for one (tenant, chain), per §9.5: the chain's policy (overrides, else stored, read for
	 * each operation so an edit applies at once on every replica) ← the tenant's overrides for THAT
	 * chain. Address-valued fields never cross chains.
	 */
	const tenantPolicy = async (
		caller: Pick<RelayCaller, "session" | "tenant" | "chain">,
	) => {
		const { chain } = caller;
		const resolved = await chainPolicies.resolveFor(chain.descriptor);
		return {
			...mergePolicy(resolved.policy, caller.tenant?.policy, chain.chainId),
			...(resolved.problems.length > 0
				? { chainPolicyError: resolved.problems.join("; ") }
				: {}),
			...(resolved.paymasterProblems.length > 0
				? { chainPaymasterPolicyError: resolved.paymasterProblems.join("; ") }
				: {}),
			// The 16-byte id the paymaster bills, so `sponsored-tenant-match` can cross-check a sponsored
			// operation against the session that submitted it.
			sponsorshipTenantId:
				`0x${caller.session.tenantId.replace(/-/g, "")}` as Hex,
			// The only factory `factory-binding` lets a deploying operation name on this chain.
			walletFactory: chain.factory,
		};
	};

	/** When each chain's policy problem was last logged at error level (see `relay`). */
	const chainPolicyLoggedAt = new Map<number, number>();

	/**
	 * Light per-tenant relay limit (G5.2): a shared bundler and executor balance mean one
	 * tenant must not be able to exhaust them for everyone. Hand-rolled fixed window
	 * (in-memory, single-process — acceptable for this iteration) rather than
	 * @fastify/rate-limit, because it must run AFTER requireSession resolved the tenant.
	 *
	 * One window per tenant, SHARED across chains (MC-63) and across both doors into the
	 * relay: adding a chain or a second endpoint must not raise a tenant's effective ceiling.
	 */
	const relayWindows = new Map<
		string,
		{ windowStart: number; count: number }
	>();
	/**
	 * Each user's own window inside the tenant's, taken first. Every user of a tenant shares the
	 * tenant's window, so without this one session could spend it and every other user of the
	 * tenant would get 429. A submission refused here takes no slot from the tenant's window.
	 */
	const userRelayWindows = createRateWindows({ maxKeys: MAX_USER_WINDOWS });
	const takeRelaySlot = (
		caller: Pick<RelayCaller, "session" | "tenant" | "chain">,
	): { ok: true } | { ok: false; max: number; scope: "user" | "tenant" } => {
		const refused = (max: number, scope: "user" | "tenant") => {
			metrics.useropRelayed.inc({
				status: "rate-limited",
				tenant: caller.tenant?.slug ?? "unknown",
				chain: String(caller.chain.chainId),
			});
			return { ok: false as const, max, scope };
		};
		const perUser = config.USEROP_RATE_LIMIT_PER_USER_PER_MINUTE;
		if (
			perUser > 0 &&
			userRelayWindows.take(
				`${caller.session.tenantId}:${caller.session.userId}`,
				perUser,
			) === "refused"
		)
			return refused(perUser, "user");

		const max =
			tenantRelayRateLimit(caller.tenant?.policy) ??
			config.USEROP_RATE_LIMIT_PER_MINUTE;
		const now = Date.now();
		const window = relayWindows.get(caller.session.tenantId);
		if (!window || now - window.windowStart >= 60_000) {
			relayWindows.set(caller.session.tenantId, { windowStart: now, count: 1 });
			return { ok: true };
		}
		window.count += 1;
		if (window.count > max) return refused(max, "tenant");
		return { ok: true };
	};

	/** Throws only when the bundler refuses the operation (`BundlerRpcError`), after logging it. */
	const relay = async (
		caller: RelayCaller,
		rpcOp: RpcUserOp,
	): Promise<RelayOutcome> => {
		const stopTimer = metrics.useropLatency.startTimer();
		const { session, chain, log } = caller;
		const chainLabel = String(chain.chainId);
		const tenantSlug = caller.tenant?.slug ?? "unknown";
		try {
			const userOp = toBigIntUserOp(rpcOp);

			// Hash is computed server-side against the RESOLVED chain and the server-configured
			// EntryPoint for that chain (MC-57) — never from an unvalidated value in the request
			// body, so the request cannot influence where this op is valid.
			const useropHash = getUserOperationHash({
				chainId: chain.chainId,
				entryPointAddress: chain.entryPoint,
				entryPointVersion: "0.9",
				userOperation: userOp as never,
			});

			// Per-(tenant, chain) policy: tenant jsonb overrides merged over the chain's defaults.
			const policy = await tenantPolicy(caller);
			if (policy.tenantPolicyError !== undefined) {
				// A stored row no longer matches the schema: an operator has to fix it. Until then every
				// relay for this tenant is refused by the `tenant-policy` rule below (fail closed).
				log.error(
					{
						tenant: tenantSlug,
						chainId: chain.chainId,
						issues: policy.tenantPolicyError,
					},
					"tenant policy cannot be parsed; refusing the tenant's relays",
				);
			}
			const decision = evaluatePolicy(
				{
					sender: rpcOp.sender,
					factory: rpcOp.factory,
					callData: rpcOp.callData,
					callGasLimit: userOp.callGasLimit,
					verificationGasLimit: userOp.verificationGasLimit,
					preVerificationGas: userOp.preVerificationGas,
					maxFeePerGas: userOp.maxFeePerGas,
					maxPriorityFeePerGas: userOp.maxPriorityFeePerGas,
					paymaster: rpcOp.paymaster,
					paymasterVerificationGasLimit: BigInt(
						rpcOp.paymasterVerificationGasLimit ?? "0x0",
					),
					paymasterPostOpGasLimit: BigInt(
						rpcOp.paymasterPostOpGasLimit ?? "0x0",
					),
					paymasterData: rpcOp.paymasterData,
				},
				session.walletAddress,
				policy,
			);

			const chainRule = decision.results.find(
				(result) => result.rule === "chain-policy",
			);
			if (chainRule && !chainRule.passed) {
				// The chain's policy is broken or, in production, undecided: a platform admin has to fix it
				// in the console. Boot already logged it and the audit row has it; here it is logged at
				// error level once per chain per interval, so a busy chain does not flood the error log.
				const now = Date.now();
				const last = chainPolicyLoggedAt.get(chain.chainId);
				const fields = {
					tenant: tenantSlug,
					chainId: chain.chainId,
					problems: chainRule.detail,
				};
				const message =
					"chain relay policy has a problem; refusing the chain's operations";
				if (last === undefined || now - last >= CHAIN_POLICY_LOG_INTERVAL_MS) {
					chainPolicyLoggedAt.set(chain.chainId, now);
					log.error(fields, message);
				} else log.debug(fields, message);
			}

			if (!decision.allowed) {
				// Audit-log the rejection; a conflict here means the hash already has a row
				// (someone else's or an earlier attempt) — never leak that, just reject.
				await db
					.insert(useropLog)
					.values({
						useropHash,
						chainId: chain.chainId,
						sender: rpcOp.sender,
						tenantId: session.tenantId,
						userId: session.userId,
						sessionId: session.sessionId,
						status: "rejected",
						policyResults: decision.results,
						rejectReason: decision.rejectReason,
					})
					.onConflictDoNothing({ target: useropLog.useropHash });
				log.warn(
					{ useropHash, chainId: chain.chainId, reason: decision.rejectReason },
					"userop rejected by policy",
				);
				for (const rule of decision.results.filter((r) => !r.passed)) {
					metrics.policyRejections.inc({
						rule: rule.rule,
						tenant: tenantSlug,
						chain: chainLabel,
					});
				}
				metrics.useropRelayed.inc({
					status: "rejected",
					tenant: tenantSlug,
					chain: chainLabel,
				});
				// evaluatePolicy refuses only on a failed rule, and names the first one as the reason.
				// Checked after the audit row and metrics, so a refusal is always recorded.
				const { rejectReason } = decision;
				if (rejectReason === undefined) {
					throw new Error("a refused policy decision carries no reject reason");
				}
				return { kind: "rejected", ...forCaller(decision.results) };
			}

			// R-06's linkage: one join from "we relayed this" to "why was it sponsored, and what was
			// it charged". Matched on the operation hash, which the sponsorship service records against
			// its own decision at authorisation time.
			const sponsorshipDecisionId = rpcOp.paymaster
				? (
						await db
							.select({ id: sponsorshipDecisions.id })
							.from(sponsorshipDecisions)
							.where(
								and(
									eq(sponsorshipDecisions.useropHash, useropHash),
									eq(sponsorshipDecisions.tenantId, session.tenantId),
								),
							)
							.limit(1)
					)[0]?.id
				: undefined;

			const acceptedRow = {
				useropHash,
				chainId: chain.chainId,
				sender: rpcOp.sender,
				tenantId: session.tenantId,
				userId: session.userId,
				sessionId: session.sessionId,
				status: "accepted" as const,
				policyResults: decision.results,
				rejectReason: decision.rejectReason,
				sponsorshipDecisionId,
			};
			let inserted = await db
				.insert(useropLog)
				.values(acceptedRow)
				.onConflictDoNothing({ target: useropLog.useropHash })
				.returning({ id: useropLog.id });
			if (inserted.length === 0) {
				// A refused attempt only audits the hash; it never reserves it. Anyone with a session can
				// get any op refused (the hash does not cover the signature), so an op that passes policy
				// takes over a `rejected` row rather than being told it conflicts.
				inserted = await db
					.update(useropLog)
					.set(acceptedRow)
					.where(
						and(
							eq(useropLog.useropHash, useropHash),
							eq(useropLog.status, "rejected"),
						),
					)
					.returning({ id: useropLog.id });
			}

			if (inserted.length === 0) {
				const existing = await db.query.useropLog.findFirst({
					where: eq(useropLog.useropHash, useropHash),
				});
				// Idempotent `duplicate: true` is confirmation the op was submitted — only the
				// submitter's own tenant AND user may learn that (V9). Anyone else gets the
				// generic conflict.
				const ownDuplicate =
					existing &&
					existing.tenantId === session.tenantId &&
					existing.userId === session.userId;
				if (ownDuplicate && existing.status === "submitted") {
					return {
						kind: "submitted",
						userOperationHash: useropHash,
						duplicate: true,
					};
				}
				// An `accepted` row was never confirmed by the bundler: its send had an unknown outcome,
				// or is still in flight. The bundler may have lost it (a restart drops its in-memory
				// queue), so answering `duplicate: true` here could report a send that never happens.
				// Send it again instead. That is safe: the bundler returns the hash of an operation it
				// already holds, and the EntryPoint nonce stops a second execution.
				if (ownDuplicate && existing.status === "accepted") {
					return await send(existing.id, useropHash, { resend: true });
				}
				return { kind: "conflict" };
			}

			return await send(inserted[0].id, useropHash, { resend: false });
		} finally {
			// rejected and failed ops observe the histogram too (was success-path only)
			stopTimer({ tenant: tenantSlug, chain: chainLabel });
		}

		/**
		 * Sends the operation to the bundler and records the answer on its `accepted` row. A resend
		 * answers `duplicate: true` once the bundler accepts it, and never marks the row `failed`.
		 */
		async function send(
			rowId: string,
			useropHash: Hex,
			{ resend }: { resend: boolean },
		): Promise<RelayOutcome> {
			try {
				// Submitted to the submission endpoint configured for the RESOLVED chain, and to
				// no other (MC-58).
				const bundlerHash = await chain.bundler.sendUserOperation(
					rpcOp as unknown as Record<string, unknown>,
				);
				if (bundlerHash.toLowerCase() !== useropHash.toLowerCase()) {
					log.warn(
						{ useropHash, bundlerHash, chainId: chain.chainId },
						"bundler returned a different userop hash than computed",
					);
				}
				await db
					.update(useropLog)
					.set({ status: "submitted", bundlerResponse: { bundlerHash } })
					.where(eq(useropLog.id, rowId));
				metrics.useropRelayed.inc({
					status: "submitted",
					tenant: tenantSlug,
					chain: chainLabel,
				});
				// the server-computed hash is the canonical id (log key, status endpoint, idempotency)
				return resend
					? {
							kind: "submitted",
							userOperationHash: useropHash,
							duplicate: true,
						}
					: { kind: "submitted", userOperationHash: useropHash };
			} catch (error) {
				// Only the bundler's own JSON-RPC error is a definite refusal. Any other error (a time or
				// size limit, a dropped connection, a proxy's 5xx) can come after the bundler took the
				// operation, so it may still be in the bundler's queue. Recording it as failed would tell
				// the user it did not happen while it lands on chain, and a fresh retry could then run
				// the same transfer twice.
				if (!(error instanceof BundlerRpcError)) {
					log.warn(
						{
							useropHash,
							reason:
								error instanceof UpstreamLimitError
									? error.reason
									: "transport",
							err: error instanceof UpstreamLimitError ? undefined : error,
							chainId: chain.chainId,
							resend,
						},
						"bundler gave no usable answer to the send; its outcome is unknown",
					);
					await db
						.update(useropLog)
						.set({
							bundlerResponse: {
								error: (error as Error).message,
								outcome: "unknown",
							},
						})
						.where(
							and(eq(useropLog.id, rowId), eq(useropLog.status, "accepted")),
						);
					metrics.useropRelayed.inc({
						status: "unknown",
						tenant: tenantSlug,
						chain: chainLabel,
					});
					return { kind: "unknown", userOperationHash: useropHash };
				}
				// An earlier send of this operation may still land, so a refused resend proves nothing
				// about it: the row stays `accepted`, and the status route settles it from the chain.
				if (resend) {
					log.warn(
						{ useropHash, chainId: chain.chainId, err: error },
						"bundler refused the resend of an unconfirmed operation",
					);
					metrics.useropRelayed.inc({
						status: "failed",
						tenant: tenantSlug,
						chain: chainLabel,
					});
					throw error;
				}
				// A concurrent resend may already have had the operation accepted. A late refusal of this
				// send must not turn that confirmed `submitted` row into `failed`.
				await db
					.update(useropLog)
					.set({
						status: "failed",
						bundlerResponse: { error: (error as Error).message },
					})
					.where(
						and(eq(useropLog.id, rowId), eq(useropLog.status, "accepted")),
					);
				metrics.useropRelayed.inc({
					status: "failed",
					tenant: tenantSlug,
					chain: chainLabel,
				});
				throw error;
			}
		}
	};

	return { tenantPolicy, takeRelaySlot, relay };
}

export type UseropRelay = ReturnType<typeof createUseropRelay>;
