import type { FastifyReply, FastifyRequest } from "fastify";
import fp from "fastify-plugin";
import type { ChainRegistry, ChainServices } from "../services/chains.js";

declare module "fastify" {
	interface FastifyRequest {
		/** The chain this request acts on — resolved and validated, never body-trusted (set by requireChain). */
		chain: ChainServices | null;
	}
	interface FastifyInstance {
		requireChain: (
			request: FastifyRequest,
			reply: FastifyReply,
		) => Promise<void>;
	}
}

/**
 * The chain set by requireChain. A route reads it only after that guard ran, so a missing
 * value is a programming error (a route without its guard): this throws instead of continuing.
 */
export function requireChainOf(request: FastifyRequest): ChainServices {
	if (!request.chain) {
		throw new Error(
			"request.chain is not set: the route is missing its requireChain guard",
		);
	}
	return request.chain;
}

/**
 * Reads the chain a request NAMES (path, body `chainId`, or query): a request, never an instruction.
 *
 * A JSON-RPC argument is never read as a chain. `/v1/paymaster` resolves the ERC-7677 chain
 * (params[2]) itself, and on the chain-less `/v1/rpc` a positional argument is the method's own:
 * the block of `eth_getStorageAt` sits at params[2] and is a hex quantity too.
 */
function extractChainId(request: FastifyRequest): number | undefined {
	// A bundler client carries no chain in its calls, so the bundler relay puts it in the path.
	const routeParams = request.params as { chainId?: unknown } | undefined;
	if (typeof routeParams?.chainId === "number") return routeParams.chainId;
	if (
		typeof routeParams?.chainId === "string" &&
		/^\d+$/.test(routeParams.chainId)
	)
		return Number(routeParams.chainId);
	const body = request.body as { chainId?: unknown } | undefined;
	if (typeof body?.chainId === "number") return body.chainId;
	const query = request.query as { chainId?: string } | undefined;
	if (query?.chainId !== undefined && /^\d+$/.test(query.chainId))
		return Number(query.chainId);
	return undefined;
}

/**
 * Per-request chain resolution (MC-51, §9.3), mirroring plugins/tenant.ts: every request
 * that acts on a chain identifies it explicitly, and the backend resolves it against the
 * closed configured registry before performing any work.
 *
 * Omission is a single-chain affordance only (MC-53): with exactly one chain configured the
 * request applies to it; with several, omission is refused as ambiguous — never guessed. A
 * mistyped or absent field must not silently reach some arbitrary chain.
 *
 * `400 unsupported-chain` (permanent) and `503 chain-unavailable` (retryable) deliberately
 * mirror the transport's 4902/4901 split (MC-52, MC-55).
 */
export default fp(
	async (app, opts: { registry: ChainRegistry }) => {
		const { registry } = opts;
		app.decorateRequest("chain", null);

		app.decorate(
			"requireChain",
			async (request: FastifyRequest, reply: FastifyReply) => {
				const named = extractChainId(request);
				if (named === undefined) {
					if (registry.size === 1) {
						request.chain = registry.sole;
						return;
					}
					return reply.code(400).send({
						error: "chain-required",
						message:
							"chainId is required: this deployment serves several chains",
						servedChainIds: registry.servedChainIds(),
					});
				}
				const chain = registry.tryGet(named);
				if (!chain) {
					return reply.code(400).send({
						error: "unsupported-chain",
						message: `this deployment does not serve chain ${named}`,
						servedChainIds: registry.servedChainIds(),
					});
				}
				if (chain.status !== "ready") {
					return reply.code(503).send({
						error: "chain-unavailable",
						message: `chain ${named} is temporarily unavailable`,
					});
				}
				request.chain = chain;
			},
		);
	},
	{ name: "chain" },
);
