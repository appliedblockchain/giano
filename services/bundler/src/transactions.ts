import {
	type Address,
	type Hex,
	keccak256,
	type PublicClient,
	type RpcTransactionReceipt,
} from "viem";
import type { PrivateKeyAccount } from "viem/accounts";
import { ERROR_CODES, nodeErrorText, RpcError } from "./errors.js";
import { maxBigInt } from "./pvg.js";

/**
 * The executor's own transactions: signing and sending one at a nonce, reading its receipt, and
 * what the market asks of a transaction sent now.
 */

const SEND_ATTEMPTS = 3;

export type Fees = { maxFeePerGas: bigint; maxPriorityFeePerGas: bigint };

/** A transaction as it was broadcast. */
export type Sent = {
	hash: Hex;
	nonce: number;
	gas: bigint;
	maxFeePerGas: bigint;
	maxPriorityFeePerGas: bigint;
	legacy: boolean;
};

/**
 * A cancellation's fees: the executor pays them, so they follow the market, never only the
 * operation's own tip — a near-zero tip bumped by a percentage stays near zero and never lands.
 */
export function cancellationFees(bumped: Fees, market: Fees): Fees {
	return {
		maxFeePerGas: maxBigInt(bumped.maxFeePerGas, market.maxFeePerGas),
		maxPriorityFeePerGas: maxBigInt(
			bumped.maxPriorityFeePerGas,
			market.maxPriorityFeePerGas,
		),
	};
}

export type Transactions = ReturnType<typeof createTransactions>;

export function createTransactions(options: {
	client: PublicClient;
	chainId: number;
}) {
	const { client, chainId } = options;

	const send = async (
		executor: PrivateKeyAccount,
		tx: {
			to: Address;
			data: Hex;
			gas: bigint;
			maxFeePerGas: bigint;
			maxPriorityFeePerGas: bigint;
			legacy: boolean;
			nonce?: number;
			onHash: (hash: Hex) => void;
			value?: bigint;
		},
	): Promise<Sent> => {
		let nonce =
			tx.nonce ??
			(await client.getTransactionCount({
				address: executor.address,
				blockTag: "pending",
			}));
		for (let attempt = 1; ; attempt++) {
			const serialized = await executor.signTransaction(
				tx.legacy
					? {
							chainId,
							type: "legacy",
							to: tx.to,
							data: tx.data,
							value: tx.value ?? 0n,
							gas: tx.gas,
							nonce,
							gasPrice: tx.maxFeePerGas,
						}
					: {
							chainId,
							type: "eip1559",
							to: tx.to,
							data: tx.data,
							value: tx.value ?? 0n,
							gas: tx.gas,
							nonce,
							maxFeePerGas: tx.maxFeePerGas,
							maxPriorityFeePerGas: tx.maxPriorityFeePerGas,
						},
			);
			const hash = keccak256(serialized);
			try {
				await client.request({
					method: "eth_sendRawTransaction",
					params: [serialized],
				});
			} catch (error) {
				const message = String(
					(error as Error)?.message ?? error,
				).toLowerCase();
				// The node holds this very transaction already (geth: "already known", anvil: "already
				// imported"): a re-sent transaction, which is what was wanted.
				if (
					!message.includes("already known") &&
					!message.includes("already imported")
				) {
					// Another process using the same key (a rolling deploy) took this nonce: take the next.
					const nonceTaken =
						message.includes("nonce too low") ||
						message.includes("replacement transaction underpriced");
					if (nonceTaken && tx.nonce === undefined && attempt < SEND_ATTEMPTS) {
						nonce = await client.getTransactionCount({
							address: executor.address,
							blockTag: "pending",
						});
						continue;
					}
					throw new RpcError(
						ERROR_CODES.internal,
						`the bundler could not send its transaction: ${nodeErrorText(error)}`,
					);
				}
			}
			tx.onHash(hash);
			return {
				hash,
				nonce,
				gas: tx.gas,
				maxFeePerGas: tx.maxFeePerGas,
				maxPriorityFeePerGas: tx.maxPriorityFeePerGas,
				legacy: tx.legacy,
			};
		}
	};

	const receiptOf = async (hash: Hex): Promise<RpcTransactionReceipt | null> =>
		(await client.request({
			method: "eth_getTransactionReceipt",
			params: [hash],
		})) as RpcTransactionReceipt | null;

	/** What the node would ask of a transaction sent now. */
	const marketFees = async (legacy: boolean): Promise<Fees> => {
		if (legacy) {
			const gasPrice = await client.getGasPrice();
			return { maxFeePerGas: gasPrice, maxPriorityFeePerGas: gasPrice };
		}
		const { maxFeePerGas, maxPriorityFeePerGas } =
			await client.estimateFeesPerGas();
		return { maxFeePerGas, maxPriorityFeePerGas };
	};

	return { send, receiptOf, marketFees };
}
