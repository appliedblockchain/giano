import {
	chargesNoGas,
	PAYMASTER_MIN_POST_OP_GAS_LIMIT,
} from "@appliedblockchain/giano-contracts";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import type { Address, Hex } from "viem";
import { z } from "zod";
import type { AppConfig } from "../config.js";
import { requireSessionOf } from "../plugins/auth.js";
import type { ChainRegistry } from "../services/chains.js";
import {
	createRateWindows,
	MAX_USER_WINDOWS,
} from "../services/rate-window.js";
import type { SponsorshipRuleResult } from "../services/sponsorship-rules.js";
import {
	packUints,
	type RelayCapField,
	type ServiceRefusalReason,
	type SponsorshipMethod,
} from "../services/sponsorship-service.js";

/**
 * The ERC-7677 sponsorship service.
 *
 * One route speaking JSON-RPC 2.0, reached the same way everything else is — through the tenant's
 * own edge, same-origin under `/api` — so standard wallet tooling can point at
 * `https://wallet.tenant.example/api/v1/paymaster` and a tenant running its own interface needs no
 * Giano-specific integration work.
 */

const hexData = z.string().regex(/^0x[0-9a-fA-F]*$/) as z.ZodType<Hex>;
const hexQuantity = z.string().regex(/^0x[0-9a-fA-F]+$/) as z.ZodType<Hex>;
const address = z.string().regex(/^0x[0-9a-fA-F]{40}$/) as z.ZodType<Address>;

/**
 * The operation as a wallet hands it to a paymaster service. Gas fields are optional because
 * `pm_getPaymasterStubData` is called *during* estimation, before some of them are known.
 */
const candidateOpSchema = z
	.object({
		sender: address,
		nonce: hexQuantity,
		callData: hexData,
		callGasLimit: hexQuantity.optional(),
		verificationGasLimit: hexQuantity.optional(),
		preVerificationGas: hexQuantity.optional(),
		maxFeePerGas: hexQuantity.optional(),
		maxPriorityFeePerGas: hexQuantity.optional(),
		factory: address.optional(),
		factoryData: hexData.optional(),
		paymaster: address.optional(),
		paymasterVerificationGasLimit: hexQuantity.optional(),
		paymasterPostOpGasLimit: hexQuantity.optional(),
		paymasterData: hexData.optional(),
		signature: hexData.optional(),
	})
	.strip();

const jsonRpcRequestSchema = z.object({
	jsonrpc: z.literal("2.0"),
	id: z.union([z.string(), z.number(), z.null()]),
	method: z.enum(["pm_getPaymasterStubData", "pm_getPaymasterData"]),
	/** `[userOp, entryPoint, chainId, context]` — the ERC-7677 parameter shape. */
	params: z.tuple([candidateOpSchema, address, hexQuantity]).rest(z.unknown()),
});

/**
 * Accepted and ignored in v1, except for an optional pre-flight hint. Unknown keys are rejected
 * rather than silently dropped, so a tenant cannot come to depend on a field we do not honour.
 */
const contextSchema = z
	.object({ preflight: z.boolean().optional() })
	.strict()
	.optional();

/**
 * §5.4 of the specification. The wallet keys its behaviour off these, never off the message.
 *
 * Three of them are not rule outcomes and so are not in the engine's own reason union:
 * `chain-or-entrypoint-mismatch` is settled before the rules run, `temporarily-unavailable`
 * is deliberately separate from every rule refusal so that an outage cannot be mistaken for a
 * misconfiguration, and `sender-limit` is the reservation ledger's bound on one wallet's live
 * authorisations.
 */
type RefusalReason = ServiceRefusalReason | "chain-or-entrypoint-mismatch";

/** The reasons worth retrying as they are: an outage, and a wallet waiting for its own operations. */
const RETRYABLE_REASONS: ReadonlySet<RefusalReason> = new Set([
	"temporarily-unavailable",
	"sender-limit",
]);

const REASON_CODES: Record<RefusalReason, number> = {
	"sponsorship-disabled": -32001,
	"no-sponsorship-config": -32002,
	"contract-not-allowed": -32003,
	"function-not-allowed": -32004,
	"wallet-management-not-sponsored": -32005,
	"cost-exceeds-cap": -32006,
	"insufficient-balance": -32007,
	"tenant-in-deficit": -32008,
	"not-your-wallet": -32009,
	"chain-or-entrypoint-mismatch": -32010,
	"temporarily-unavailable": -32011,
	"sender-limit": -32012,
};

const JSON_RPC_INVALID_PARAMS = -32602;

/**
 * When gas limits are absent — which they are during estimation — the service has to assume
 * something to evaluate the cost cap and the balance at all. Assuming *generously* is the only
 * safe direction: a stub that under-assumed would tell the user their transaction is sponsorable
 * and then refuse it at signing time, after they had already approved.
 */
const ESTIMATION_DEFAULTS = {
	callGasLimit: 1_000_000n,
	verificationGasLimit: 1_000_000n,
	preVerificationGas: 100_000n,
	paymasterVerificationGasLimit: 150_000n,
	paymasterPostOpGasLimit: PAYMASTER_MIN_POST_OP_GAS_LIMIT,
} as const;

export default async function paymasterRoutes(
	instance: FastifyInstance,
	opts: { config: AppConfig; registry: ChainRegistry },
) {
	const app = instance.withTypeProvider<ZodTypeProvider>();
	const { config, registry } = opts;

	/**
	 * Per-tenant limit with its own budget, separate from the relay's: pre-flight traffic is
	 * legitimate and frequent, and it must not be usable to hammer the signer.
	 *
	 * Inside it, each user has a window of their own, taken first. The tenant's window is shared by
	 * every user of the tenant, so without the user's one session could spend it and every other
	 * user would get 429. A request refused by the user's window takes no slot from the tenant's.
	 */
	const windows = new Map<string, { windowStart: number; count: number }>();
	const userWindows = createRateWindows({ maxKeys: MAX_USER_WINDOWS });
	const rateLimit = async (request: FastifyRequest, reply: FastifyReply) => {
		const session = request.session;
		if (!session) return;
		const perUser = config.SPONSORSHIP_RATE_LIMIT_PER_USER_PER_MINUTE;
		if (
			perUser > 0 &&
			userWindows.take(`${session.tenantId}:${session.userId}`, perUser) ===
				"refused"
		) {
			return reply.code(429).send({
				error: "rate-limited",
				message: `sponsorship rate limit of ${perUser}/minute per user exceeded`,
			});
		}
		const limit = config.SPONSORSHIP_RATE_LIMIT_PER_MINUTE;
		const key = session.tenantId;
		const nowMs = Date.now();
		const entry = windows.get(key);
		if (!entry || nowMs - entry.windowStart >= 60_000) {
			windows.set(key, { windowStart: nowMs, count: 1 });
			return;
		}
		entry.count += 1;
		if (entry.count > limit) {
			return reply.code(429).send({
				error: "rate-limited",
				message: `sponsorship rate limit of ${limit}/minute exceeded`,
			});
		}
	};

	app.post(
		"/v1/paymaster",
		{
			preHandler: [app.requireSession, rateLimit],
			schema: {
				tags: ["paymaster"],
				summary:
					"ERC-7677 paymaster service (pm_getPaymasterStubData, pm_getPaymasterData)",
				description:
					"Decides whether to sponsor a user operation for the session's tenant, and if so issues an " +
					"authorisation the paymaster contract verifies on-chain. Refusals carry a stable machine-readable " +
					"reason in `error.data.reason`.",
				security: [{ session: [] }],
				body: jsonRpcRequestSchema,
				response: {
					200: z.object({
						jsonrpc: z.literal("2.0"),
						id: z.union([z.string(), z.number(), z.null()]),
						result: z
							.object({
								paymaster: address,
								paymasterData: hexData,
								paymasterVerificationGasLimit: hexQuantity,
								paymasterPostOpGasLimit: hexQuantity,
							})
							.optional(),
						error: z
							.object({
								code: z.number(),
								message: z.string(),
								data: z
									.object({
										reason: z.string(),
										retryable: z.boolean(),
										ruleResults: z.array(
											z.object({
												rule: z.string(),
												passed: z.boolean(),
												detail: z.string().optional(),
											}),
										),
									})
									.optional(),
							})
							.optional(),
					}),
				},
			},
		},
		async (request) => {
			const session = requireSessionOf(request);
			const { id, method, params } = request.body;
			const [op, entryPoint, chainIdHex, rawContext] = params as [
				z.infer<typeof candidateOpSchema>,
				Address,
				Hex,
				unknown,
			];

			const rpcError = (
				code: number,
				message: string,
				reason?: RefusalReason,
				ruleResults: SponsorshipRuleResult[] = [],
			) => ({
				jsonrpc: "2.0" as const,
				id,
				error: {
					code,
					message,
					...(reason
						? {
								data: {
									reason,
									retryable: RETRYABLE_REASONS.has(reason),
									ruleResults,
								},
							}
						: {}),
				},
			});

			// R-14, §10.1. ERC-7677 already puts the chain on the wire (params[2]); the service now
			// ROUTES on it instead of rejecting all but one. The chain and the EntryPoint are still
			// validated against server configuration, never trusted from the request — this only
			// widens what "server configuration" contains (MC-70).
			const chain = registry.tryGet(Number(BigInt(chainIdHex)));
			if (!chain) {
				return rpcError(
					REASON_CODES["chain-or-entrypoint-mismatch"],
					`this service does not sponsor operations on chain ${Number(BigInt(chainIdHex))}`,
					"chain-or-entrypoint-mismatch",
				);
			}
			if (chain.status !== "ready") {
				// Retryable, and distinct from the permanent refusal above (MC-55).
				return rpcError(
					REASON_CODES["temporarily-unavailable"],
					`chain ${chain.chainId} is temporarily unavailable`,
					"temporarily-unavailable",
				);
			}
			if (entryPoint.toLowerCase() !== chain.entryPoint.toLowerCase()) {
				return rpcError(
					REASON_CODES["chain-or-entrypoint-mismatch"],
					`this service sponsors operations for EntryPoint ${chain.entryPoint} on chain ${chain.chainId}`,
					"chain-or-entrypoint-mismatch",
				);
			}
			// Sponsorship may be enabled per chain (MC-65): a chain with no paymaster sponsors nothing.
			const sponsorship = chain.sponsorship;
			if (!sponsorship) {
				return rpcError(
					REASON_CODES["sponsorship-disabled"],
					`gas sponsorship is not enabled on chain ${chain.chainId}`,
					"sponsorship-disabled",
				);
			}

			const context = contextSchema.safeParse(rawContext ?? undefined);
			if (!context.success) {
				return rpcError(
					JSON_RPC_INVALID_PARAMS,
					`unsupported context keys: ${context.error.issues.map((i) => i.path.join(".")).join(", ")}`,
				);
			}

			// R-13, checked here as well as inside the rules engine. The engine's version is what lands
			// in the audit trail; this one keeps a foreign sender from reaching the ledger at all.
			if (op.sender.toLowerCase() !== session.walletAddress.toLowerCase()) {
				request.log.warn(
					{
						alert: "sponsorship-foreign-sender",
						sender: op.sender,
						sessionWallet: session.walletAddress,
					},
					"sponsorship requested for a wallet the session does not own",
				);
				return rpcError(
					REASON_CODES["not-your-wallet"],
					"sponsorship is only issued for the session's own wallet",
					"not-your-wallet",
				);
			}

			// The authorisation binds initCode (its hash is signed), so a signed operation cannot swap in
			// another factory. The pin still matters: initCode runs during validation, before the relay's
			// target allowlist or any sponsorship rule sees the operation, so only the chain's own wallet
			// factory is sponsored, as the relay's `factory-binding` rule requires.
			if (
				op.factory &&
				op.factory.toLowerCase() !== chain.factory.toLowerCase()
			) {
				return rpcError(
					JSON_RPC_INVALID_PARAMS,
					`only operations deploying through this chain's wallet factory ${chain.factory} are sponsored`,
				);
			}

			// The fields filled in here, so a stub does not hold the placeholders to the relay's caps.
			const estimatedFields = new Set<RelayCapField>();
			const quantity = (field: RelayCapField, fallback: bigint) => {
				const value = op[field];
				if (value !== undefined) return BigInt(value);
				estimatedFields.add(field);
				return fallback;
			};

			const callGasLimit = quantity(
				"callGasLimit",
				ESTIMATION_DEFAULTS.callGasLimit,
			);
			const verificationGasLimit = quantity(
				"verificationGasLimit",
				ESTIMATION_DEFAULTS.verificationGasLimit,
			);
			const preVerificationGas = quantity(
				"preVerificationGas",
				ESTIMATION_DEFAULTS.preVerificationGas,
			);
			const maxFeePerGas = quantity("maxFeePerGas", 0n);
			const maxPriorityFeePerGas = quantity(
				"maxPriorityFeePerGas",
				maxFeePerGas,
			);
			const paymasterVerificationGasLimit = quantity(
				"paymasterVerificationGasLimit",
				ESTIMATION_DEFAULTS.paymasterVerificationGasLimit,
			);
			const paymasterPostOpGasLimit = quantity(
				"paymasterPostOpGasLimit",
				ESTIMATION_DEFAULTS.paymasterPostOpGasLimit,
			);

			// Refused rather than raised: the authorisation signs this limit, so the client must send the
			// value it will submit. Refusing the stub as well tells the wallet before the user approves.
			if (paymasterPostOpGasLimit < PAYMASTER_MIN_POST_OP_GAS_LIMIT) {
				return rpcError(
					JSON_RPC_INVALID_PARAMS,
					`paymasterPostOpGasLimit must be at least ${PAYMASTER_MIN_POST_OP_GAS_LIMIT}, so the paymaster can settle the charge`,
				);
			}

			// A zero fee makes the gas part of the maximum charge zero. That is only true of a gasless
			// chain, so elsewhere it is refused rather than defaulted: the wallet is expected to estimate
			// fees from the chain. "Gasless" is decided by `chargesNoGas`, the check giano-bundler makes:
			// a gas price of 0 and, on an OP Stack chain, an L1 fee of 0. On such a chain the cap and the
			// balance still apply, to the fee alone, and the EntryPoint charges the paymaster at most
			// maxFeePerGas, so a later base fee cannot cost more. Whether the chain is OP Stack is decided
			// once per chain, from the bundler's configured `chainType` (`chainTypeOnce`), and only asked
			// once the gas price is 0: a chain that charges gas is refused without it.
			if (maxFeePerGas === 0n && method === "pm_getPaymasterData") {
				let gasless: boolean;
				try {
					gasless = await chargesNoGas(chain.publicClient, {
						opStack: async () => (await chain.chainType()) === "op-stack",
					});
				} catch (err) {
					request.log.warn(
						{ err, chainId: chain.chainId },
						"could not read whether the chain charges for gas",
					);
					return rpcError(
						REASON_CODES["temporarily-unavailable"],
						`chain ${chain.chainId} is temporarily unavailable`,
						"temporarily-unavailable",
					);
				}
				if (!gasless) {
					return rpcError(
						JSON_RPC_INVALID_PARAMS,
						"maxFeePerGas is required to authorise sponsorship",
					);
				}
			}

			const outcome = await sponsorship.decide({
				method: (method === "pm_getPaymasterStubData"
					? "stub"
					: "data") satisfies SponsorshipMethod,
				session,
				nonce: BigInt(op.nonce),
				accountGasLimits: packUints(verificationGasLimit, callGasLimit),
				gasFees: packUints(maxPriorityFeePerGas, maxFeePerGas),
				// requireSession has set the request's tenant: from its origin, or from the session.
				tenantPolicy: request.tenant?.policy,
				estimatedFields,
				candidate: {
					sender: op.sender,
					callData: op.callData,
					callGasLimit,
					verificationGasLimit,
					preVerificationGas,
					maxFeePerGas,
					paymasterVerificationGasLimit,
					paymasterPostOpGasLimit,
					...(op.factory
						? { factory: op.factory, factoryData: op.factoryData ?? "0x" }
						: {}),
				},
			});

			if (outcome.outcome === "refused") {
				request.log.info(
					{
						sponsorship: "refused",
						reason: outcome.reason,
						method,
						decisionId: outcome.decisionId,
					},
					"sponsorship refused",
				);
				return rpcError(
					REASON_CODES[outcome.reason],
					outcome.message,
					outcome.reason,
					outcome.ruleResults,
				);
			}

			return {
				jsonrpc: "2.0" as const,
				id,
				result: {
					paymaster: outcome.paymaster,
					paymasterData: outcome.paymasterData,
					paymasterVerificationGasLimit:
						`0x${outcome.paymasterVerificationGasLimit.toString(16)}` as Hex,
					paymasterPostOpGasLimit:
						`0x${outcome.paymasterPostOpGasLimit.toString(16)}` as Hex,
				},
			};
		},
	);
}
