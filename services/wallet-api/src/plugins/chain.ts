import type { FastifyReply, FastifyRequest } from "fastify";
import fp from "fastify-plugin";
import { ApiError } from "../errors.js";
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
 * Reads the chain a request NAMES, in the one place its route defines: the path (`/:chainId`, the
 * relays and the platform routes) or the query (`?chainId=`, the admin and tx-mappings routes). A
 * request, never an instruction. Nothing in a body names the chain here: `/v1/paymaster` reads its
 * ERC-7677 chain parameter itself.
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
 * A request that names no chain is refused with `400 chain-required`, also where one chain is
 * configured (MC-53): the chain is never implied, so a client written against one chain keeps
 * working when a second is added.
 *
 * `400 unsupported-chain` (permanent) and `503 chain-unavailable` (retryable) deliberately
 * mirror the transport's 4902/4901 split (MC-52, MC-55).
 */
export default fp(
	async (app, opts: { registry: ChainRegistry }) => {
		const { registry } = opts;
		app.decorateRequest("chain", null);

		app.decorate("requireChain", async (request: FastifyRequest) => {
			const named = extractChainId(request);
			if (named === undefined) {
				throw new ApiError(
					400,
					"chain-required",
					"chainId is required: name the chain this request acts on",
					{ servedChainIds: registry.servedChainIds() },
				);
			}
			const chain = registry.tryGet(named);
			if (!chain) {
				throw new ApiError(
					400,
					"unsupported-chain",
					`this deployment does not serve chain ${named}`,
					{ servedChainIds: registry.servedChainIds() },
				);
			}
			if (chain.status !== "ready") {
				throw new ApiError(
					503,
					"chain-unavailable",
					`chain ${named} is temporarily unavailable`,
				);
			}
			request.chain = chain;
		});
	},
	{ name: "chain" },
);
