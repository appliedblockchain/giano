import type { FastifyBaseLogger } from "fastify";
import { z } from "zod";
import { methodLabel } from "../plugins/metrics.js";
import type { ChainServices } from "./chains.js";
import { NodeRpcError } from "./node-rpc.js";
import { createRateWindows } from "./rate-window.js";
import { UpstreamLimitError } from "./upstream-fetch.js";

/**
 * The read relay's core, behind two doors: the tenant relay (`/v1/rpc`, tenant-bound by Origin)
 * and the platform relay (`/v1/platform/rpc/:chainId`, platform admin session). Each door decides
 * who is calling and which key their rate window is counted under; what may be forwarded, and how
 * the node's answer comes back, is decided here once.
 *
 * Read-only by construction: the allowlist is the whole contract.
 */

/** What viem's public client and the wallet's own reads actually call. Nothing that spends or mutates. */
export const READ_METHODS = new Set([
	"eth_call",
	"eth_getCode",
	"eth_getBalance",
	"eth_getStorageAt",
	"eth_getTransactionCount",
	"eth_estimateGas",
	"eth_gasPrice",
	"eth_maxPriorityFeePerGas",
	"eth_feeHistory",
	"eth_blockNumber",
	"eth_getBlockByNumber",
	"eth_getBlockByHash",
	"eth_getTransactionByHash",
	"eth_getTransactionReceipt",
	"eth_getLogs",
	"net_version",
]);

/** The methods counted under their own name; any other method is counted as "other". */
const LABELLED_METHODS: ReadonlySet<string> = new Set([
	...READ_METHODS,
	"eth_chainId",
]);

const jsonRpcId = z.union([z.string(), z.number(), z.null()]);

/**
 * The longest JSON-RPC method name either relay serves is under 40 characters. A refusal echoes the
 * method back and takes no rate-limit slot, so a longer name is refused by the schema (400) instead.
 */
const MAX_METHOD_LENGTH = 64;
export const jsonRpcMethodSchema = z.string().max(MAX_METHOD_LENGTH);

/** One request object. A batch array fails this, which is the point: one call, one slot. */
export const jsonRpcRequestSchema = z.object({
	jsonrpc: z.literal("2.0"),
	id: jsonRpcId,
	method: jsonRpcMethodSchema,
	params: z.array(z.unknown()).optional(),
});

export const jsonRpcResponseSchema = z.object({
	jsonrpc: z.literal("2.0"),
	id: jsonRpcId,
	result: z.unknown().optional(),
	error: z
		.object({
			code: z.number(),
			message: z.string(),
			data: z.unknown().optional(),
		})
		.optional(),
});

/**
 * `-32601`/`-32602`/`-32603` are JSON-RPC's own; `-32021`/`-32023` mean what they mean on `/v1/bundler`.
 * A node past the time or size limit (G37) gave no usable answer, so it is `-32023` too. The message
 * and the counted outcome say which limit.
 */
const CODES = {
	"method-not-found": -32601,
	"invalid-params": -32602,
	internal: -32603,
	"rate-limited": -32021,
	"node-unavailable": -32023,
	"node-timeout": -32023,
	"node-response-too-large": -32023,
} as const;

export type JsonRpcRequest = z.infer<typeof jsonRpcRequestSchema>;
export type JsonRpcResponse = z.infer<typeof jsonRpcResponseSchema>;

export type RelayOutcome = keyof typeof CODES | "ok" | "node-error";

/** Labels every count carries; `extra` is whatever the door adds (the tenant, for the tenant relay). */
export type RelayLabels<Extra> = Extra & {
	method: string;
	chain: string;
	outcome: RelayOutcome;
};

export type ReadRelayOptions<Extra> = {
	limitPerMinute: number;
	/** What a caller over its limit is told. The door knows whose limit it is. */
	limitMessage: string;
	/**
	 * A narrower window inside the key's, for a door whose key is shared by callers it cannot tell
	 * apart otherwise (the tenant relay: no session, the tenant comes from the Origin header).
	 * Counted per (key, client key), taken before the key's window. Absent: the key's window alone.
	 */
	client?: { limitPerMinute: number; limitMessage: string };
	/** The most client windows held at once. For tests; the default is `MAX_KEYS`. */
	maxClientKeys?: number;
	/**
	 * A door's own refusal for a request the allowlist admits — its params, not its method.
	 * Returns the reason to refuse with (`-32602`), or undefined to forward. Runs before the rate
	 * window, so a refused request costs no slot.
	 */
	guard?: (method: string, params: unknown[]) => string | undefined;
	count: (labels: RelayLabels<Extra>) => void;
};

/**
 * The most windows each of the relay's two maps holds. The door's own keys (a tenant, a platform
 * session) are an operator's records and never come near it. Client keys are addresses the caller
 * can multiply (an IPv6 /48 holds 65,536 /64s), so this is what bounds the memory they can take:
 * about 10 MB at the cap.
 */
const MAX_KEYS = 50_000;

export function createReadRelay<Extra extends object = object>(
	opts: ReadRelayOptions<Extra>,
) {
	const keyWindows = createRateWindows({ maxKeys: MAX_KEYS });
	const clientWindows = createRateWindows({
		maxKeys: opts.maxClientKeys ?? MAX_KEYS,
	});
	const clientLimit = opts.client;

	/**
	 * The client's window first: a client over its own limit is refused without spending a slot of
	 * the key's window, which is the point of having one. A client the map has no room to count
	 * ("untracked", see rate-window.ts) is held by the key's window alone, as every client was
	 * before the client window existed.
	 */
	const takeSlot = (
		key: string,
		clientKey: string | undefined,
	): "ok" | "client-limit" | "key-limit" => {
		if (
			clientLimit &&
			clientKey !== undefined &&
			clientWindows.take(`${key}:${clientKey}`, clientLimit.limitPerMinute) ===
				"refused"
		)
			return "client-limit";
		// The backstop fails closed: a key that cannot be counted is not served.
		return keyWindows.take(key, opts.limitPerMinute) === "ok"
			? "ok"
			: "key-limit";
	};

	return {
		async handle({
			body,
			chain,
			key,
			clientKey,
			log,
			labels: extra,
		}: {
			body: JsonRpcRequest;
			chain: ChainServices;
			/** Whose rate window this call counts against. */
			key: string;
			/** Which caller under that key this is, when the door has a client window (`opts.client`). */
			clientKey?: string;
			log: FastifyBaseLogger;
			labels: Extra;
		}): Promise<JsonRpcResponse> {
			const { id, method, params = [] } = body;
			// The method-not-found refusal below is counted but takes no rate-limit slot, so the
			// method label must never be the caller's own text: each new value is a series kept forever.
			const labels = {
				...extra,
				method: methodLabel(method, LABELLED_METHODS),
				chain: String(chain.chainId),
			};

			const ok = (result: unknown): JsonRpcResponse => {
				opts.count({ ...labels, outcome: "ok" });
				return { jsonrpc: "2.0", id, result };
			};
			const fail = (
				reason: keyof typeof CODES,
				message: string,
			): JsonRpcResponse => {
				opts.count({ ...labels, outcome: reason });
				return { jsonrpc: "2.0", id, error: { code: CODES[reason], message } };
			};

			if (method === "eth_chainId")
				return ok(`0x${chain.chainId.toString(16)}`);

			if (!READ_METHODS.has(method)) {
				return fail(
					"method-not-found",
					`${method} is not relayed — this endpoint forwards read-only chain methods and nothing else`,
				);
			}
			const refusal = opts.guard?.(method, params);
			if (refusal) return fail("invalid-params", refusal);
			const slot = takeSlot(key, clientKey);
			if (slot !== "ok")
				return fail(
					"rate-limited",
					slot === "client-limit" && clientLimit
						? clientLimit.limitMessage
						: opts.limitMessage,
				);
			try {
				return ok(await chain.nodeRpc.call(method, params));
			} catch (error) {
				if (error instanceof NodeRpcError) {
					// The node's own answer, code and all — a revert reason must reach the caller intact.
					opts.count({ ...labels, outcome: "node-error" });
					return {
						jsonrpc: "2.0",
						id,
						error: {
							code: error.code,
							message: error.message,
							...(error.data === undefined ? {} : { data: error.data }),
						},
					};
				}
				if (error instanceof UpstreamLimitError) {
					log.warn(
						{ reason: error.reason, method, chainId: chain.chainId },
						"rpc relay: node call hit its limit",
					);
					return error.reason === "timeout"
						? fail("node-timeout", "the chain RPC did not answer in time")
						: fail(
								"node-response-too-large",
								"the chain RPC response is too large to relay",
							);
				}
				log.error(
					{ err: error, method, chainId: chain.chainId },
					"rpc relay: node unreachable",
				);
				return fail("node-unavailable", "the chain RPC could not be reached");
			}
		},
	};
}

const HEX_QUANTITY = /^0x[0-9a-fA-F]+$/;

/**
 * Bounds `eth_getLogs` to what a log window can cost: a single block by hash, or a numeric range
 * of at most `maxBlocks`. Block tags are refused because their span cannot be known without asking
 * the node for the head — and `earliest`→`latest` is exactly the query this exists to stop.
 */
export function boundedLogsGuard(maxBlocks: number) {
	const limit = `eth_getLogs must name a blockHash, or hex fromBlock and toBlock spanning at most ${maxBlocks} blocks`;
	return (method: string, params: unknown[]): string | undefined => {
		if (method !== "eth_getLogs") return undefined;
		const filter = params[0] as
			| { blockHash?: unknown; fromBlock?: unknown; toBlock?: unknown }
			| undefined;
		if (!filter || typeof filter !== "object") return limit;
		if (typeof filter.blockHash === "string") {
			// A blockHash filter is one block by definition; a range alongside it is malformed.
			return filter.fromBlock === undefined && filter.toBlock === undefined
				? undefined
				: limit;
		}
		const { fromBlock, toBlock } = filter;
		if (
			typeof fromBlock !== "string" ||
			typeof toBlock !== "string" ||
			!HEX_QUANTITY.test(fromBlock) ||
			!HEX_QUANTITY.test(toBlock)
		)
			return limit;
		const span = BigInt(toBlock) - BigInt(fromBlock) + 1n;
		return span <= BigInt(maxBlocks) ? undefined : limit;
	};
}
