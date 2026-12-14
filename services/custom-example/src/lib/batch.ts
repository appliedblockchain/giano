import type { Address, Hex } from "./format";
import { type ActionApi, waitForReceipt } from "./run";

/** One call of an EIP-5792 batch. */
export type BatchCall = { to: Address; value?: Hex; data?: Hex };

/** What `wallet_getCallsStatus` answers (EIP-5792 2.0.0), the fields the demo reads. */
export type CallsStatus = {
	id: string;
	chainId: string;
	atomic: boolean;
	/** 100 while there is no receipt, 200 when the batch succeeded, 500 when it reverted. */
	status: number;
	receipts?: { status: string; transactionHash: string; logs: unknown[] }[];
};

/** `wallet_sendCalls`' request, as the demo sends it: every call executes, or none does. */
export function sendCallsParams(
	chainId: number,
	from: Address,
	calls: BatchCall[],
) {
	return {
		version: "2.0.0",
		chainId: `0x${chainId.toString(16)}`,
		from,
		atomicRequired: true,
		calls,
	} as const;
}

/**
 * Asks the provider whether it sends atomic batches on this chain (`wallet_getCapabilities`).
 * A connector release without EIP-5792 passes the method to the chain's node, which does not know
 * it: that failure, or an answer without `atomic`, means the batch is not sent.
 */
export async function assertAtomicBatches(
	api: ActionApi,
	account: Address,
	chainId: number,
): Promise<void> {
	const hexChainId = `0x${chainId.toString(16)}`;
	let capabilities: Record<string, { atomic?: { status?: string } }>;
	try {
		capabilities = await api.provider.request({
			method: "wallet_getCapabilities",
			params: [account, [hexChainId]],
		});
	} catch (error) {
		throw new Error(
			`this connector does not answer wallet_getCapabilities, so it has no EIP-5792 batches: ${error instanceof Error ? error.message.split("\n")[0] : String(error)}`,
		);
	}
	const atomic = capabilities?.[hexChainId]?.atomic?.status;
	if (atomic !== "supported" && atomic !== "ready") {
		throw new Error(
			`the wallet reports no atomic batches on chain ${hexChainId} (wallet_getCapabilities answered ${JSON.stringify(capabilities)})`,
		);
	}
}

/** Asks `wallet_getCallsStatus` once a second until the batch is final, or the deadline passes. */
export async function waitForCallsStatus(
	api: ActionApi,
	id: string,
	{ timeoutMs = 60_000, intervalMs = 1_000 } = {},
): Promise<CallsStatus> {
	const deadline = Date.now() + timeoutMs;
	for (;;) {
		const status = await api.provider.request<CallsStatus>({
			method: "wallet_getCallsStatus",
			params: [id],
		});
		if (status.status !== 100) return status;
		if (Date.now() > deadline) {
			throw new Error(
				`batch ${id} still has no receipt after ${timeoutMs / 1000} s (wallet_getCallsStatus answered 100)`,
			);
		}
		await new Promise((resolve) => setTimeout(resolve, intervalMs));
	}
}

/**
 * wallet_getCapabilities → wallet_sendCalls → batch id (recorded at once; it is the user
 * operation's hash) → wallet_getCallsStatus until final. The user operation's receipt is then
 * read too, because it names the paymaster that paid and the EIP-5792 status does not.
 */
export async function submitCalls(
	api: ActionApi,
	account: Address,
	chainId: number,
	calls: BatchCall[],
): Promise<CallsStatus> {
	await assertAtomicBatches(api, account, chainId);
	const { id } = await api.provider.request<{ id: string }>({
		method: "wallet_sendCalls",
		params: [sendCallsParams(chainId, account, calls)],
	});
	api.update({ userOpHash: id, status: "submitted" });
	const status = await waitForCallsStatus(api, id);
	await waitForReceipt(api, id);
	// waitForReceipt records the receipt as the result; the batch's own status is the result here.
	api.update({ result: status });
	return status;
}
