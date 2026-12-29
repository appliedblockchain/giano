import type { Logger } from "pino";
import {
	type Address,
	BaseError,
	ExecutionRevertedError,
	type Hex,
	type PublicClient,
	type RpcTransactionReceipt,
} from "viem";
import type { PrivateKeyAccount } from "viem/accounts";
import type { ChainType } from "./config.js";
import {
	handleOpsData,
	handleOpsGasFloor,
	USER_OPERATION_EVENT,
} from "./entrypoint.js";
import {
	decodeEntryPointRevert,
	type EntryPointRevert,
	ERROR_CODES,
	nodeErrorText,
	RpcError,
	revertData,
	validationError,
} from "./errors.js";
import { createLanes, laneAcrossRead } from "./lanes.js";
import type { Metrics } from "./metrics.js";
import { createPrecheck } from "./precheck.js";
import { maxBigInt, scale } from "./pvg.js";
import { createReputation, entityAtFault } from "./reputation.js";
import {
	cancellationFees,
	createTransactions,
	type Sent,
} from "./transactions.js";
import { nonceKey, nonceSequence, type UserOp, userOpHash } from "./userop.js";

export { laneAcrossRead } from "./lanes.js";
export { entityAtFault } from "./reputation.js";
export { cancellationFees } from "./transactions.js";

/**
 * Submission: one operation, one `handleOps([op], executor)` transaction, sent the moment an
 * executor is free. There is no mempool and no bundling. Each executor key is a lane holding at
 * most one transaction in flight, so its nonce never has a gap; more keys, more lanes.
 *
 * The transaction is priced at the operation's own fees. The EntryPoint reimburses the executor at
 * `min(maxFeePerGas, baseFee + maxPriorityFeePerGas)` of the operation, which is then exactly what
 * the transaction pays per gas, and preVerificationGas covers the gas it does not meter.
 */

export type TrackedStatus = "queued" | "submitted" | "included" | "failed";

export type Tracked = {
	hash: Hex;
	op: UserOp;
	status: TrackedStatus;
	/** Every transaction broadcast for it, latest last — any one of them may be the one mined. */
	transactions: Hex[];
	/** The mined transaction, once there is one. */
	transactionHash?: Hex;
	error?: string;
	updatedAt: number;
};

export type SubmitterOptions = {
	client: PublicClient;
	chainId: number;
	/** Whether the chain charges an L1 data fee, which a fee of 0 would leave unpaid. */
	chainType: ChainType;
	entryPoint: Address;
	executors: PrivateKeyAccount[];
	resubmitTimeoutMs: number;
	maxReplacements: number;
	/**
	 * The least maxPriorityFeePerGas accepted, in percent of the chain's current tip (the gas price
	 * on a legacy chain). An operation tipped far below the market sits unmined until the executor
	 * pays to cancel its transaction. 0 turns the check off.
	 */
	minPriorityFeePercent: number;
	/** The deployment's own paymasters, never banned for an on-chain revert. */
	trustedPaymasters: Address[];
	/** The deployment's own account factories, never banned for an on-chain revert. */
	trustedFactories: Address[];
	pollIntervalMs: number;
	log: Logger;
	metrics: Metrics;
};

/** How long a finished operation stays answerable from memory, before lookups go to the chain. */
const RETAIN_MS = 60 * 60 * 1000;
/** A replacement must outbid the transaction it replaces; nodes require at least 10%. */
const REPLACEMENT_BUMP_PERCENT = 115n;
/** How often the replay of a reverted handleOps is asked of a node that cannot run it. */
const REPLAY_ATTEMPTS = 3;
/** A cancellation is re-priced this many times at most; past that the lane waits, and says so. */
const MAX_CANCEL_BUMPS = 3;
/** How long one executor status read is shared by the callers that ask for it. */
const EXECUTOR_STATUS_REUSE_MS = 5_000;

/**
 * The longest a lane can hold one transaction while the submitter still works on it: the first
 * send, each re-send, the cancellation and its bumps, each given the resubmit
 * timeout, with one more for the last receipt. A lane held longer is stuck, waiting on the node.
 */
export function laneStuckAfterMs(options: {
	resubmitTimeoutMs: number;
	maxReplacements: number;
}): number {
	return (
		(options.maxReplacements + MAX_CANCEL_BUMPS + 3) * options.resubmitTimeoutMs
	);
}

export type Submitter = ReturnType<typeof createSubmitter>;

/** One executor lane, as `giano_executors` reports it. */
export type ExecutorStatus = {
	address: Address;
	balance: bigint;
	/** The lane holds a transaction in flight. */
	busy: boolean;
	/** When (ms since the epoch) the lane took the transaction it holds; undefined while idle. */
	busySince: number | undefined;
	latestNonce: number;
	/** Ahead of `latestNonce` while a transaction is in the node's mempool. */
	pendingNonce: number;
};

export function createSubmitter(options: SubmitterOptions) {
	const { client, chainId, entryPoint, executors, log, metrics } = options;
	const chain = String(chainId);
	const tracked = new Map<Hex, Tracked>();
	/** Operations waiting for an earlier nonce of the same sender and key: predecessor → waiting. */
	const successors = new Map<Hex, Hex>();
	const reputation = createReputation(options);
	const { refuseBanned } = reputation;

	// ── executor lanes ──────────────────────────────────────────────────────────────────────
	const lanes = createLanes(executors);
	const { acquire, release } = lanes;
	const { send, receiptOf, marketFees } = createTransactions({
		client,
		chainId,
	});
	/** The executors' status, shared for a few seconds: each read is 1 + 3N node calls. */
	let recentStatus:
		| {
				at: number;
				status: Promise<{ gasPrice: bigint; executors: ExecutorStatus[] }>;
		  }
		| undefined;

	const readExecutorStatus = async (): Promise<{
		gasPrice: bigint;
		executors: ExecutorStatus[];
	}> => {
		const [gasPrice, rows] = await Promise.all([
			client.getGasPrice(),
			Promise.all(
				executors.map(async (executor) => {
					const { address } = executor;
					// Read the lane before and after the nonces: a transaction mined during the reads
					// would otherwise pair the old pending nonce with an idle lane, a false "stuck".
					const busyBefore = lanes.busy(executor);
					const sinceBefore = lanes.since(address);
					const [balance, latestNonce, pendingNonce] = await Promise.all([
						client.getBalance({ address }),
						client.getTransactionCount({ address, blockTag: "latest" }),
						client.getTransactionCount({ address, blockTag: "pending" }),
					]);
					metrics.executorBalance.set(
						{ chain, executor: address },
						Number(balance),
					);
					return {
						address,
						balance,
						...laneAcrossRead(
							{ busy: busyBefore, since: sinceBefore },
							{
								busy: lanes.busy(executor),
								since: lanes.since(address),
							},
						),
						latestNonce,
						pendingNonce,
					};
				}),
			),
		]);
		return { gasPrice, executors: rows };
	};

	/**
	 * The real EntryPoint, the real state, the executor as sender: if handleOps would revert, so
	 * would the transaction, so nothing is sent that this does not pass.
	 */
	const simulate = async (op: UserOp, executor: Address): Promise<bigint> => {
		try {
			// `latest`, not the node's default: some nodes (anvil) estimate against the pending block,
			// where our own in-flight transaction has already used the operation's nonce.
			return await client.estimateGas({
				account: executor,
				to: entryPoint,
				data: handleOpsData(op, executor),
				blockTag: "latest",
			});
		} catch (error) {
			throw validationError(decodeEntryPointRevert(error));
		}
	};

	/** Checks that need no simulation, in the order Alto made them (precheck.ts). */
	const precheck = createPrecheck({
		client,
		chainId,
		chainType: options.chainType,
		entryPoint,
		beneficiary: () => executors[0].address,
		minPriorityFeePercent: options.minPriorityFeePercent,
	});

	const finish = (
		entry: Tracked,
		status: "included" | "failed",
		detail: { transactionHash?: Hex; error?: string } = {},
	) => {
		entry.status = status;
		entry.updatedAt = Date.now();
		Object.assign(entry, detail);
		const next = successors.get(entry.hash);
		if (next) {
			successors.delete(entry.hash);
			const successor = tracked.get(next);
			if (successor) void submitQueued(successor);
		}
	};

	/** A queued operation's turn: validated now, against the state its predecessor left. */
	const submitQueued = async (entry: Tracked) => {
		try {
			await submit(entry);
		} catch (error) {
			log.warn(
				{ userOpHash: entry.hash, err: error },
				"queued user operation failed validation and was dropped",
			);
			metrics.userOperations.inc({ chain, outcome: "dropped" });
			finish(entry, "failed", { error: (error as Error).message });
		}
	};

	/** Validate on a free lane and broadcast; resolves once the transaction is in the node's mempool. */
	const submit = async (entry: Tracked) => {
		refuseBanned(entry.op);
		const executor = await acquire();
		let handedOff = false;
		try {
			// The ban may have come while this operation waited for a lane, or while it was simulated:
			// operations of other senders that share a factory or paymaster queue up behind its revert.
			refuseBanned(entry.op);
			const gasEstimate = await simulate(entry.op, executor.address);
			refuseBanned(entry.op);
			const sent = await broadcast(entry, executor, gasEstimate);
			entry.status = "submitted";
			entry.updatedAt = Date.now();
			metrics.userOperations.inc({ chain, outcome: "submitted" });
			log.info(
				{
					userOpHash: entry.hash,
					transactionHash: sent.hash,
					executor: executor.address,
					nonce: sent.nonce,
				},
				"user operation submitted",
			);
			handedOff = true;
			void watch(entry, executor, sent).finally(() => release(executor));
		} finally {
			if (!handedOff) release(executor);
		}
	};

	const broadcast = async (
		entry: Tracked,
		executor: PrivateKeyAccount,
		gasEstimate: bigint,
	): Promise<Sent> => {
		const { op } = entry;
		const block = await client.getBlock({ blockTag: "latest" });
		// precheck refused a legacy-priced operation whose priority fee is below its max fee
		const legacy = block.baseFeePerGas == null;
		// EntryPoint v0.9 aborts the whole transaction (AA95) unless 63/64 of the gas left at the
		// inner call covers the execution limits, so the estimate is floored at what that needs.
		const gas = maxBigInt(scale(gasEstimate, 110n), handleOpsGasFloor(op));
		return send(executor, {
			data: handleOpsData(op, executor.address),
			to: entryPoint,
			gas,
			maxFeePerGas: op.maxFeePerGas,
			maxPriorityFeePerGas: op.maxPriorityFeePerGas,
			legacy,
			onHash: (hash) => entry.transactions.push(hash),
		});
	};

	/**
	 * Holds the lane until the nonce is used: by our transaction (included, or reverted), sent again
	 * at the same fees at each timeout, or by the cancellation sent once maxReplacements timeouts
	 * have passed.
	 */
	const watch = async (
		entry: Tracked,
		executor: PrivateKeyAccount,
		first: Sent,
	) => {
		let latest = first;
		let lastSentAt = Date.now();
		let replacements = 0;
		let cancelled = false;
		let cancelBumps = 0;
		const sentHashes: Hex[] = [first.hash];
		try {
			for (;;) {
				await sleep(options.pollIntervalMs);
				for (const hash of [...sentHashes].reverse()) {
					const receipt = await receiptOf(hash).catch(() => null);
					if (!receipt) continue;
					await settle(entry, receipt, hash, first.gas);
					return;
				}
				const mined = await client
					.getTransactionCount({
						address: executor.address,
						blockTag: "latest",
					})
					.catch(() => undefined);
				if (mined !== undefined && mined > latest.nonce) {
					// The nonce moved on without any of our transactions: one more look, then it is gone.
					await sleep(options.pollIntervalMs);
					for (const hash of sentHashes) {
						const receipt = await receiptOf(hash).catch(() => null);
						if (receipt) return await settle(entry, receipt, hash, first.gas);
					}
					if (entry.status !== "failed") {
						metrics.userOperations.inc({ chain, outcome: "dropped" });
						finish(entry, "failed", {
							error: "the executor nonce was used by another transaction",
						});
					}
					log.warn(
						{
							userOpHash: entry.hash,
							executor: executor.address,
							nonce: latest.nonce,
						},
						"executor nonce consumed by a foreign transaction",
					);
					return;
				}
				if (Date.now() - lastSentAt < options.resubmitTimeoutMs) continue;

				// The handleOps is never re-priced: it is sent at the operation's own fees, which is all
				// the EntryPoint reimburses, so any replacement the node accepts (at least 10% more)
				// would leave the executor out of pocket. The same transaction is sent again instead:
				// the node may have dropped it, and a fairly priced operation can need a few blocks.
				// It is cancelled only once maxReplacements timeouts have passed.
				let stillValid = !cancelled && replacements < options.maxReplacements;
				if (stillValid) {
					stillValid = await simulate(entry.op, executor.address).then(
						() => true,
						(error) => {
							log.warn(
								{ userOpHash: entry.hash, err: error },
								"stuck user operation no longer validates; cancelling its transaction",
							);
							return false;
						},
					);
				}
				const onHash = (hash: Hex) => {
					// re-sending the same transaction gives the same hash again
					if (sentHashes.includes(hash)) return;
					sentHashes.push(hash);
					if (!cancelled) entry.transactions.push(hash);
				};
				try {
					if (stillValid) {
						replacements++;
						latest = await send(executor, {
							to: entryPoint,
							data: handleOpsData(entry.op, executor.address),
							gas: latest.gas,
							legacy: latest.legacy,
							nonce: latest.nonce,
							onHash,
							maxFeePerGas: latest.maxFeePerGas,
							maxPriorityFeePerGas: latest.maxPriorityFeePerGas,
						});
						log.warn(
							{
								userOpHash: entry.hash,
								transactionHash: latest.hash,
								replacements,
							},
							"user operation transaction sent again at the operation's own fees",
						);
					} else if (cancelBumps >= MAX_CANCEL_BUMPS) {
						log.error(
							{
								userOpHash: entry.hash,
								executor: executor.address,
								nonce: latest.nonce,
							},
							"executor nonce still stuck after cancelling; the lane waits for it — check the executor balance and the node",
						);
					} else {
						cancelBumps++;
						if (!cancelled) {
							cancelled = true;
							metrics.userOperations.inc({ chain, outcome: "dropped" });
							finish(entry, "failed", {
								error: "not included in time; the transaction was cancelled",
							});
						}
						// A zero-value transfer to itself at the same nonce frees the lane; if the original
						// is mined first instead, the receipt check above still finds it.
						// It is the executor's own transaction, so it is priced at the market: bumping a
						// below-market tip by a percentage would never reach an includable price. The bump
						// is the least a node accepts for a replacement at the same nonce.
						const bumped = {
							maxFeePerGas:
								scale(latest.maxFeePerGas, REPLACEMENT_BUMP_PERCENT) + 1n,
							maxPriorityFeePerGas:
								scale(latest.maxPriorityFeePerGas, REPLACEMENT_BUMP_PERCENT) +
								1n,
						};
						const fees = cancellationFees(
							bumped,
							await marketFees(latest.legacy).catch(() => bumped),
						);
						latest = await send(executor, {
							to: executor.address,
							data: "0x",
							gas: 21_000n,
							legacy: latest.legacy,
							nonce: latest.nonce,
							onHash,
							...fees,
						});
						log.warn(
							{
								userOpHash: entry.hash,
								transactionHash: latest.hash,
								nonce: latest.nonce,
							},
							"cancelling the stuck executor nonce",
						);
					}
				} catch (error) {
					log.error(
						{ userOpHash: entry.hash, err: error },
						"could not re-send or cancel the stuck transaction",
					);
				}
				lastSentAt = Date.now();
			}
		} catch (error) {
			log.error(
				{ userOpHash: entry.hash, err: error },
				"lost track of a submitted user operation",
			);
		} finally {
			void refreshBalance(executor.address);
		}
	};

	/**
	 * Replays a reverted handleOps, with its gas, on the state its block left, for the FailedOp
	 * reason the receipt does not carry. `undefined` when the replay passes. `unavailable` when the
	 * node could not run it (it has not seen the block yet, or no longer holds its state): that says
	 * nothing about the operation, so it is tried again and then left unjudged.
	 */
	const replayRevert = async (
		entry: Tracked,
		receipt: RpcTransactionReceipt,
		gas: bigint,
	): Promise<
		EntryPointRevert | undefined | { kind: "unavailable"; message: string }
	> => {
		for (let attempt = 1; ; attempt++) {
			try {
				await client.call({
					account: receipt.from,
					to: entryPoint,
					data: handleOpsData(entry.op, receipt.from),
					gas,
					blockNumber: BigInt(receipt.blockNumber),
				});
				return undefined;
			} catch (error) {
				const reverted =
					revertData(error) !== undefined ||
					(error instanceof BaseError &&
						error.walk(
							(cause) => cause instanceof ExecutionRevertedError,
						) instanceof ExecutionRevertedError);
				if (reverted) return decodeEntryPointRevert(error);
				if (attempt >= REPLAY_ATTEMPTS)
					return { kind: "unavailable", message: nodeErrorText(error) };
				await sleep(options.pollIntervalMs);
			}
		}
	};

	const settle = async (
		entry: Tracked,
		receipt: RpcTransactionReceipt,
		hash: Hex,
		gas: bigint,
	) => {
		const event = receipt.logs.find(
			(eventLog) =>
				eventLog.address.toLowerCase() === entryPoint.toLowerCase() &&
				eventLog.topics[0] === USER_OPERATION_EVENT &&
				eventLog.topics[1]?.toLowerCase() === entry.hash.toLowerCase(),
		);
		if (event) {
			metrics.userOperations.inc({ chain, outcome: "included" });
			log.info(
				{
					userOpHash: entry.hash,
					transactionHash: hash,
					blockNumber: Number(receipt.blockNumber),
				},
				"user operation included",
			);
			finish(entry, "included", { transactionHash: hash });
		} else if (entry.transactions.includes(hash)) {
			// Our handleOps was mined and reverted: the executor paid for it and nobody reimbursed it.
			// It passed simulation and failed on chain; the entity at fault is refused from now on.
			const revert = await replayRevert(entry, receipt, gas);
			// A replay the node could not run names nobody: banning the sender for it would lock a
			// real user out over a node error.
			const found =
				revert?.kind === "unavailable"
					? undefined
					: entityAtFault(entry.op, revert);
			// The deployment's own paymaster and factory are run by its operator and shared by every
			// user: banning one would stop every sponsored operation, or every account creation, so
			// their reverts are only logged.
			const fault = reputation.bannable(found);
			if (fault) reputation.ban(fault.address);
			metrics.userOperations.inc({ chain, outcome: "reverted" });
			log.error(
				{
					userOpHash: entry.hash,
					transactionHash: hash,
					reason:
						revert === undefined
							? "not reproduced"
							: revert.kind === "failed-op"
								? revert.reason
								: revert.kind === "unavailable"
									? `replay unavailable: ${revert.message}`
									: revert.message,
					blamed: found ?? null,
					banned: fault !== undefined,
				},
				"handleOps transaction reverted on chain",
			);
			finish(entry, "failed", {
				transactionHash: hash,
				error: "the handleOps transaction reverted",
			});
		} else {
			log.info(
				{ userOpHash: entry.hash, transactionHash: hash },
				"executor nonce freed by cancellation",
			);
		}
	};

	const refreshBalance = async (address: Address) => {
		try {
			metrics.executorBalance.set(
				{ chain, executor: address },
				Number(await client.getBalance({ address })),
			);
		} catch {
			// the next refresh tries again
		}
	};

	// Finished operations are forgotten after a while; lookups then come from the chain's logs.
	const pruner = setInterval(() => {
		const cutoff = Date.now() - RETAIN_MS;
		for (const [hash, entry] of tracked) {
			if (
				(entry.status === "included" || entry.status === "failed") &&
				entry.updatedAt < cutoff
			)
				tracked.delete(hash);
		}
		reputation.prune();
	}, 60_000);
	pruner.unref();

	return {
		executors: executors.map((executor) => executor.address),
		/**
		 * Every executor's balance and nonces, read now, and whether its lane holds a transaction, with
		 * the chain's gas price: what an operator needs to keep submission funded (B7). Addresses only.
		 */
		/** A lane held longer than this is stuck: see laneStuckAfterMs. */
		laneStuckAfterMs: laneStuckAfterMs(options),
		executorStatus(): Promise<{
			gasPrice: bigint;
			executors: ExecutorStatus[];
		}> {
			if (
				recentStatus &&
				Date.now() - recentStatus.at < EXECUTOR_STATUS_REUSE_MS
			)
				return recentStatus.status;
			const status = readExecutorStatus();
			recentStatus = { at: Date.now(), status };
			// A failed read is not reused.
			status.catch(() => {
				if (recentStatus?.status === status) recentStatus = undefined;
			});
			return status;
		},
		refreshBalances: () =>
			Promise.all(
				executors.map((executor) => refreshBalance(executor.address)),
			),
		get(hash: Hex): Tracked | undefined {
			return tracked.get(hash.toLowerCase() as Hex);
		},
		pending(): number {
			let count = 0;
			for (const entry of tracked.values())
				if (entry.status === "queued" || entry.status === "submitted") count++;
			return count;
		},
		stop() {
			clearInterval(pruner);
		},

		/** eth_sendUserOperation: resolves with the operation hash once its transaction is broadcast. */
		async send(op: UserOp): Promise<Hex> {
			const hash = userOpHash(op, entryPoint, chainId).toLowerCase() as Hex;
			const known = tracked.get(hash);
			if (known && known.status !== "failed") return hash;

			// Same sender and nonce as an operation still in flight (a re-signed copy, say): only one
			// can ever validate, and sending both would revert the second handleOps at the executor's cost.
			const rival = [...tracked.values()].find(
				(other) =>
					(other.status === "queued" || other.status === "submitted") &&
					other.op.sender === op.sender &&
					other.op.nonce === op.nonce,
			);
			if (rival) {
				throw new RpcError(
					ERROR_CODES.invalidParams,
					"AA25 invalid account nonce: Another UserOperation with same sender and nonce is already being processed",
				);
			}

			// Tracked before the first await, so a concurrent duplicate is answered by the check above.
			const entry: Tracked = {
				hash,
				op,
				status: "queued",
				transactions: [],
				updatedAt: Date.now(),
			};
			tracked.set(hash, entry);
			try {
				await precheck(op);

				// Same sender, same nonce key, the very next sequence after an operation still in flight:
				// it cannot validate until that one lands, so it waits for it rather than being refused.
				const predecessor = [...tracked.values()].find(
					(other) =>
						other !== entry &&
						(other.status === "queued" || other.status === "submitted") &&
						other.op.sender === op.sender &&
						nonceKey(other.op.nonce) === nonceKey(op.nonce) &&
						nonceSequence(other.op.nonce) + 1n === nonceSequence(op.nonce),
				);
				if (predecessor && !successors.has(predecessor.hash)) {
					successors.set(predecessor.hash, hash);
					log.info(
						{ userOpHash: hash, after: predecessor.hash },
						"user operation queued behind its predecessor",
					);
					return hash;
				}

				await submit(entry);
			} catch (error) {
				tracked.delete(hash);
				metrics.userOperations.inc({ chain, outcome: "rejected" });
				throw error;
			}
			return hash;
		},
	};
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
