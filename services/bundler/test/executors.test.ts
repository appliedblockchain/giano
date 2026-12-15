import { GAS_PRICE_ORACLE } from "@appliedblockchain/giano-contracts";
import { pino } from "pino";
import {
	createPublicClient,
	custom,
	encodeAbiParameters,
	numberToHex,
	type PublicClient,
} from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { describe, expect, it, vi } from "vitest";
import type { ChainType } from "../src/config.js";
import { ERROR_CODES } from "../src/errors.js";
import { createMetrics } from "../src/metrics.js";
import { staticPreVerificationGas } from "../src/pvg.js";
import {
	cancellationFees,
	createSubmitter,
	laneAcrossRead,
	laneStuckAfterMs,
} from "../src/submitter.js";
import type { UserOp } from "../src/userop.js";

/**
 * giano_executors' source: the real executorStatus over a faked node, so the lanes, the timing of
 * the reads and the absence of keys are those the bundler actually reports.
 */

const keys = [generatePrivateKey(), generatePrivateKey()];
const executors = keys.map((key) => privateKeyToAccount(key));

function submitter(
	client: Partial<PublicClient>,
	chainType: ChainType = "default",
) {
	return createSubmitter({
		client: client as PublicClient,
		chainId: 84532,
		chainType,
		entryPoint: "0x433709009B8330FDa32311DF1C2AFA402eD8D009",
		executors,
		resubmitTimeoutMs: 30_000,
		maxReplacements: 3,
		pollIntervalMs: 1_000,
		log: pino({ level: "silent" }),
		metrics: createMetrics(),
	});
}

const node = (reads: { count: number }) => ({
	getGasPrice: async () => 1_000_000_000n,
	getBalance: async () => {
		reads.count++;
		return 10n ** 18n;
	},
	getTransactionCount: async ({ blockTag }: { blockTag?: string }) =>
		blockTag === "pending" ? 6 : 5,
});

describe("executorStatus", () => {
	it("reports idle lanes by address, never a key, and shares one read for a few seconds", async () => {
		const reads = { count: 0 };
		const subject = submitter(node(reads));
		const first = await subject.executorStatus();
		expect(
			first.executors.map((lane) => [lane.address, lane.busy, lane.busySince]),
		).toEqual(
			executors.map((executor) => [executor.address, false, undefined]),
		);
		const text = JSON.stringify(first, (_, value) =>
			typeof value === "bigint" ? value.toString() : value,
		);
		for (const key of keys) expect(text).not.toContain(key.slice(2));
		await subject.executorStatus();
		expect(reads.count).toBe(executors.length);
		subject.stop();
	});

	it("reads a lane as busy when it was busy before or after the nonces, so a transaction mined mid-read is not a false stuck lane", () => {
		// mined during the read: busy before, idle after
		expect(
			laneAcrossRead(
				{ busy: true, since: 1_000 },
				{ busy: false, since: undefined },
			),
		).toEqual({ busy: true, busySince: 1_000 });
		// took new work during the read: the newer transaction's time
		expect(
			laneAcrossRead(
				{ busy: false, since: undefined },
				{ busy: true, since: 2_000 },
			),
		).toEqual({ busy: true, busySince: 2_000 });
		expect(
			laneAcrossRead(
				{ busy: false, since: undefined },
				{ busy: false, since: undefined },
			),
		).toEqual({ busy: false, busySince: undefined });
	});

	it("gives up on a lane after every replacement and cancel bump has had its time", () => {
		expect(
			laneStuckAfterMs({ resubmitTimeoutMs: 30_000, maxReplacements: 3 }),
		).toBe(9 * 30_000);
	});

	it("prices a cancellation at the market, so a near-zero operation tip cannot hold a lane", () => {
		const bumped = { maxFeePerGas: 1_200_000_000n, maxPriorityFeePerGas: 7n };
		const market = {
			maxFeePerGas: 1_500_000_000n,
			maxPriorityFeePerGas: 100_000_000n,
		};
		expect(cancellationFees(bumped, market)).toEqual(market);
		// never below the bump the node requires of a replacement
		const high = {
			maxFeePerGas: 3_000_000_000n,
			maxPriorityFeePerGas: 2_000_000_000n,
		};
		expect(cancellationFees(high, market)).toEqual(high);
	});
});

describe("submission on an OP Stack chain", () => {
	/** What the mocked GasPriceOracle answers to getL1Fee, in wei. */
	const L1_FEE = 1_000_000_000_000n;
	const baseFeePerGas = 1_000_000_000n;

	/** Answers the latest block and getL1Fee; anything else (a simulation) fails. */
	const opStackNode = (methods: string[]) =>
		createPublicClient({
			transport: custom(
				{
					async request({
						method,
						params,
					}: {
						method: string;
						params: unknown[];
					}) {
						methods.push(method);
						if (method === "eth_getBlockByNumber")
							return {
								number: "0x10",
								hash: `0x${"11".repeat(32)}`,
								parentHash: `0x${"22".repeat(32)}`,
								timestamp: "0x6553f100",
								gasLimit: "0x1c9c380",
								gasUsed: "0x0",
								transactions: [],
								baseFeePerGas: numberToHex(baseFeePerGas),
							};
						if (
							method === "eth_call" &&
							(params[0] as { to: string }).to.toLowerCase() ===
								GAS_PRICE_ORACLE.toLowerCase()
						)
							return encodeAbiParameters([{ type: "uint256" }], [L1_FEE]);
						throw new Error(`unexpected ${method}`);
					},
				},
				{ retryCount: 0 },
			),
		}) as PublicClient;

	const op: UserOp = {
		sender: "0xd6120f4D7a2b48735EFFc7eA0731cB18B3a25A98",
		nonce: 0n,
		callData: "0xb61d27f6",
		callGasLimit: 100_000n,
		verificationGasLimit: 100_000n,
		preVerificationGas: 0n,
		maxFeePerGas: 2_000_000_000n,
		maxPriorityFeePerGas: 1_000_000n,
		signature: `0x${"ab".repeat(65)}`,
	};

	it("refuses a preVerificationGas that covers the static overhead but not the L1 data fee", async () => {
		const methods: string[] = [];
		const subject = submitter(opStackNode(methods), "op-stack");
		const staticOnly = {
			...op,
			preVerificationGas: staticPreVerificationGas(op, "exact"),
		};
		await expect(subject.send(staticOnly)).rejects.toThrow(
			/preVerificationGas is not enough/,
		);
		// refused before the executor simulates, let alone sends, anything
		expect(methods).not.toContain("eth_estimateGas");

		// with the L1 fee in L2 gas at the operation's price on top, the floor is met
		const price = baseFeePerGas + op.maxPriorityFeePerGas;
		const l1Gas = (L1_FEE + price - 1n) / price;
		const outcome = await subject
			.send({
				...staticOnly,
				preVerificationGas: staticOnly.preVerificationGas + l1Gas,
			})
			.then(
				() => "",
				(caught: unknown) => (caught as Error).message,
			);
		expect(outcome).not.toMatch(/preVerificationGas is not enough/);
		subject.stop();
	});
});

describe("legacy-priced chains", () => {
	it("refuses an operation whose priority fee is below its max fee, which a legacy transaction would pay in full", async () => {
		const request = vi.fn(async () => undefined);
		const subject = submitter({
			getBlock: (async () => ({ baseFeePerGas: null })) as never,
			estimateGas: async () => 100_000n,
			getTransactionCount: async () => 5,
			request: request as never,
		});
		const op: UserOp = {
			sender: "0xd6120f4D7a2b48735EFFc7eA0731cB18B3a25A98",
			nonce: 3n,
			callData: "0xb61d27f6",
			callGasLimit: 60_000n,
			verificationGasLimit: 800_000n,
			preVerificationGas: 0n,
			maxFeePerGas: 2_000_000_000n,
			maxPriorityFeePerGas: 1n,
			signature: `0x${"ab".repeat(65)}`,
		};
		op.preVerificationGas = staticPreVerificationGas(op, "exact");
		await expect(subject.send(op)).rejects.toThrow(
			/maxPriorityFeePerGas must equal maxFeePerGas/,
		);
		expect(request).not.toHaveBeenCalled();
		subject.stop();
	});
});

describe("revert ban", () => {
	it("refuses a sender whose handleOps passed simulation and reverted on chain, without simulating it again", async () => {
		let simulations = 0;
		const subject = submitter({
			getBlock: (async () => ({ baseFeePerGas: 1n })) as never,
			estimateGas: async () => {
				simulations++;
				return 100_000n;
			},
			getTransactionCount: async () => 0,
			getBalance: async () => 10n ** 18n,
			// every transaction is accepted and mined without a UserOperationEvent: a revert
			request: (async ({ method }: { method: string }) =>
				method === "eth_getTransactionReceipt"
					? { logs: [], blockNumber: "0x1" }
					: null) as never,
		});
		const op = (nonce: bigint): UserOp => ({
			sender: "0x000000000000000000000000000000000000dEaD",
			nonce,
			callData: "0x",
			callGasLimit: 100_000n,
			verificationGasLimit: 100_000n,
			preVerificationGas: 200_000n,
			maxFeePerGas: 2n,
			maxPriorityFeePerGas: 1n,
			signature: "0x",
		});
		const first = await subject.send(op(0n));
		await expect
			.poll(() => subject.get(first)?.status, { timeout: 4_000 })
			.toBe("failed");
		await expect(subject.send(op(1n))).rejects.toMatchObject({
			code: ERROR_CODES.banned,
		});
		expect(simulations).toBe(1);
		subject.stop();
	});
});
