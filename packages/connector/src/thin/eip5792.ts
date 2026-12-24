import {
	RPC_ERRORS,
	TransportRpcError,
} from "@appliedblockchain/giano-wallet-transport";
import { quantity, toHexChainId } from "./encoding";
import {
	fetchUserOpReceipt,
	type ReceiptSource,
	ReceiptUnreachableError,
	type UserOpReceiptAnswer,
} from "./receipt";

/**
 * What Giano reports for its own chain (EIP-5792): a batch sent with `wallet_sendCalls` is one
 * user operation, so its calls all execute or none does. No other capability is reported.
 */
export const GIANO_CAPABILITIES: {
	readonly atomic: { readonly status: "supported" };
} = { atomic: { status: "supported" } };

/** EIP-5792 "unknown bundle id": the id is not one `wallet_sendCalls` returns. */
const UNKNOWN_BUNDLE_ID = 5730;

/** One receipt of `wallet_getCallsStatus` (EIP-5792). */
export type GianoCallsReceipt = {
	logs: { address: string; data: string; topics: string[] }[];
	/** `0x1` when the user operation succeeded, `0x0` when it reverted. */
	status: "0x1" | "0x0";
	blockHash: string;
	blockNumber: string;
	gasUsed: string;
	/** The bundle transaction that included the user operation. */
	transactionHash: string;
};

/** What `wallet_getCallsStatus` answers (EIP-5792 2.0.0). */
export type GianoCallsStatus = {
	version: "2.0.0";
	/** The batch id: the user operation's hash. */
	id: string;
	/** The provider's chain, as hex. */
	chainId: string;
	/** Always true: a batch is one user operation. */
	atomic: true;
	/** 100 while there is no receipt, 200 when the operation succeeded, 500 when it reverted. */
	status: 100 | 200 | 500;
	receipts: GianoCallsReceipt[];
};

/**
 * The EIP-5792 status of a batch, from its user operation's receipt (ERC-4337
 * `eth_getUserOperationReceipt`), or from null when there is none yet.
 *
 * The operation's own `success` decides, not the bundle transaction's status: an operation that
 * reverts sits inside a bundle transaction that succeeded. The receipt carries the bundle
 * transaction's hash, block and gas used, and the operation's own logs, not the whole bundle's.
 */
export function toCallsStatus(
	id: string,
	chainId: string,
	receipt: unknown,
): GianoCallsStatus {
	const base = { version: "2.0.0", id, chainId, atomic: true } as const;
	if (typeof receipt !== "object" || receipt === null) {
		return { ...base, status: 100, receipts: [] };
	}
	const operation = receipt as {
		success?: unknown;
		logs?: unknown;
		receipt?: Record<string, unknown>;
	};
	const succeeded = operation.success === true;
	const bundle = operation.receipt ?? {};
	const logs = Array.isArray(operation.logs) ? operation.logs : [];
	return {
		...base,
		status: succeeded ? 200 : 500,
		receipts: [
			{
				logs: logs.map((log: Record<string, unknown>) => ({
					address: String(log.address),
					data: String(log.data),
					topics: Array.isArray(log.topics) ? log.topics.map(String) : [],
				})),
				status: succeeded ? "0x1" : "0x0",
				blockHash: String(bundle.blockHash),
				blockNumber: quantity(bundle.blockNumber),
				gasUsed: quantity(bundle.gasUsed),
				transactionHash: String(bundle.transactionHash),
			},
		],
	};
}

/**
 * EIP-5792 `wallet_getCapabilities([address, chainIds?])`: a constant, keyed by this provider's
 * chain. With `chainIds`, only the chains asked about are answered, so a question about another
 * chain alone gets an empty answer. It needs no session and never opens the popup.
 */
export function getCapabilities(
	requestParams: unknown,
	chainId: number,
): Record<string, typeof GIANO_CAPABILITIES> {
	const chainIds = Array.isArray(requestParams) ? requestParams[1] : undefined;
	if (
		Array.isArray(chainIds) &&
		!chainIds.some((id) => {
			try {
				return BigInt(id as string) === BigInt(chainId);
			} catch {
				return false;
			}
		})
	) {
		return {};
	}
	return { [toHexChainId(chainId)]: GIANO_CAPABILITIES };
}

/**
 * EIP-5792 `wallet_getCallsStatus([id])`. The id is the user operation's hash, so the status is
 * read from the same public receipt route `waitForUserOperationReceipt` polls: one fetch per
 * call, no polling here (the application, or viem's `waitForCallsStatus`, decides how often).
 *
 * The route answers "no receipt" both for an operation that is not included yet and for a hash
 * this deployment never relayed, so an id that looks like a hash but is not ours reads as
 * pending. Only an id that cannot be a hash is refused as unknown (5730).
 *
 * The answer's `chainId` is the batch's own chain, as the route reports it, which may differ
 * from this provider's when the batch went through another chain's provider.
 */
export async function getCallsStatus(
	requestParams: unknown,
	source: ReceiptSource,
	providerChainId: number,
): Promise<GianoCallsStatus> {
	const id = Array.isArray(requestParams) ? requestParams[0] : undefined;
	if (typeof id !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(id)) {
		throw new TransportRpcError(
			UNKNOWN_BUNDLE_ID,
			"wallet_getCallsStatus: unknown batch id; pass the id wallet_sendCalls returned",
		);
	}
	let answer: UserOpReceiptAnswer;
	try {
		answer = await fetchUserOpReceipt(source, id);
	} catch (error) {
		if (!(error instanceof ReceiptUnreachableError)) throw error;
		const { cause } = error;
		throw new TransportRpcError(
			RPC_ERRORS.INTERNAL,
			`wallet_getCallsStatus: the wallet service could not be reached: ${cause instanceof Error ? cause.message : String(cause)}`,
		);
	}
	// Not "pending": a failed read says nothing about the batch, and the caller may retry.
	if (!answer.ok) {
		throw new TransportRpcError(
			RPC_ERRORS.INTERNAL,
			`wallet_getCallsStatus: the wallet service answered HTTP ${answer.status}`,
		);
	}
	const { receipt, chainId } = answer;
	// The batch's own chain, which the route reads from the operation's logged row: a batch
	// sent through another chain's provider is reported on that chain, not relabelled as this
	// one. A wallet-api older than this field sends none, and the provider's chain is assumed.
	const batchChainId =
		typeof chainId === "number" && Number.isSafeInteger(chainId) && chainId > 0
			? toHexChainId(chainId)
			: toHexChainId(providerChainId);
	return toCallsStatus(id, batchChainId, receipt);
}
