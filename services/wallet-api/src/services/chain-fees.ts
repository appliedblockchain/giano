import type { PublicClient } from "viem";

/**
 * What a chain charges for gas now, as its node reports it. Sponsorship compares the fees an
 * operation offers with these (fee-sanity.ts), so it never signs a fee far above what inclusion
 * costs.
 *
 * `eip1559`: the latest block's base fee and the node's priority-fee suggestion
 * (`eth_maxPriorityFeePerGas`, what a viem wallet puts in maxPriorityFeePerGas). `legacy`: a chain
 * with no base fee, where `eth_gasPrice` is the whole price.
 */
export type LiveFees =
	| { kind: "eip1559"; baseFeePerGas: bigint; priorityFeePerGas: bigint }
	| { kind: "legacy"; gasPrice: bigint };

/** The reads a fee reading takes. A viem `PublicClient` has them all. */
export type FeeClient = {
	getBlock: () => Promise<{ baseFeePerGas?: bigint | null }>;
	getGasPrice: () => Promise<bigint>;
	request: (args: { method: "eth_maxPriorityFeePerGas" }) => Promise<unknown>;
};

export type ChainFees = {
	/**
	 * The chain's fees, at most `ttlMs` old. Throws when the node cannot be read: the caller decides
	 * what an unknown fee means, and it must never mean "any fee is fine". The error is viem's and
	 * can carry the keyed RPC URL, so it goes to the log (through the log serializers) and never
	 * into a response.
	 */
	read: () => Promise<LiveFees>;
};

/** Long enough to take the reads off the hot path, short next to any chain's block time worth caching for. */
export const CHAIN_FEES_TTL_MS = 5_000;

async function readFees(client: FeeClient): Promise<LiveFees> {
	const block = await client.getBlock();
	if (block.baseFeePerGas == null)
		return { kind: "legacy", gasPrice: await client.getGasPrice() };
	const baseFeePerGas = block.baseFeePerGas;
	let priorityFeePerGas: bigint;
	try {
		priorityFeePerGas = BigInt(
			(await client.request({ method: "eth_maxPriorityFeePerGas" })) as string,
		);
	} catch {
		// A node without the method: what viem's own estimate falls back to, the gas price above the
		// base fee. When the node is down this read fails too, and that failure is thrown.
		const gasPrice = await client.getGasPrice();
		priorityFeePerGas =
			gasPrice > baseFeePerGas ? gasPrice - baseFeePerGas : 0n;
	}
	return { kind: "eip1559", baseFeePerGas, priorityFeePerGas };
}

/**
 * One chain's fee reader: a short cache, and one read shared by the requests that arrive while it
 * is in flight. A failed read is not kept, so the next request tries the node again.
 *
 * `client` is a function because a chain's client is read from its registry entry at call time.
 */
export function createChainFees(options: {
	client: () => FeeClient;
	ttlMs?: number;
	now?: () => number;
}): ChainFees {
	const ttlMs = options.ttlMs ?? CHAIN_FEES_TTL_MS;
	const now = options.now ?? Date.now;
	let cached: { fees: LiveFees; at: number } | undefined;
	let inFlight: Promise<LiveFees> | undefined;

	return {
		read() {
			if (cached && now() - cached.at < ttlMs)
				return Promise.resolve(cached.fees);
			inFlight ??= readFees(options.client())
				.then((fees) => {
					cached = { fees, at: now() };
					return fees;
				})
				.finally(() => {
					inFlight = undefined;
				});
			return inFlight;
		},
	};
}

/** For callers that hold a viem client: the cast is the one place the two shapes meet. */
export const feeClientOf = (client: PublicClient): FeeClient =>
	client as unknown as FeeClient;
