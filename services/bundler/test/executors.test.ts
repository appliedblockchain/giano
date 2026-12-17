import { GAS_PRICE_ORACLE } from "@appliedblockchain/giano-contracts";
import { pino } from "pino";
import {
	createPublicClient,
	custom,
	encodeAbiParameters,
	encodeErrorResult,
	type Hex,
	numberToHex,
	type PublicClient,
	parseTransaction,
} from "viem";
import { entryPoint09Abi } from "viem/account-abstraction";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { describe, expect, it, vi } from "vitest";
import type { ChainType } from "../src/config.js";
import { ERROR_CODES } from "../src/errors.js";
import { createMetrics } from "../src/metrics.js";
import { staticPreVerificationGas } from "../src/pvg.js";
import {
	cancellationFees,
	createSubmitter,
	entityAtFault,
	laneAcrossRead,
	laneStuckAfterMs,
	type SubmitterOptions,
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
	overrides: Partial<SubmitterOptions> = {},
) {
	return createSubmitter({
		client: client as PublicClient,
		chainId: 84532,
		chainType,
		entryPoint: "0x433709009B8330FDa32311DF1C2AFA402eD8D009",
		executors,
		resubmitTimeoutMs: 30_000,
		maxReplacements: 3,
		minPriorityFeePercent: 50,
		trustedPaymasters: [],
		trustedFactories: [],
		pollIntervalMs: 1_000,
		log: pino({ level: "silent" }),
		metrics: createMetrics(),
		...overrides,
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

		// The floor is 80% of the L1 fee in L2 gas at the operation's price, measured now: the
		// estimator adds 25% to the same figure, and the fee moves between estimate and submission.
		const price = baseFeePerGas + op.maxPriorityFeePerGas;
		const l1Gas = (L1_FEE + price - 1n) / price;
		const floor = staticOnly.preVerificationGas + (l1Gas * 80n) / 100n;
		const outcome = (preVerificationGas: bigint) =>
			subject.send({ ...staticOnly, preVerificationGas }).then(
				() => "",
				(caught: unknown) => (caught as Error).message,
			);
		expect(await outcome(floor)).not.toMatch(
			/preVerificationGas is not enough/,
		);
		expect(await outcome(floor - 1n)).toMatch(
			/preVerificationGas is not enough/,
		);
		// an estimate made at this L1 fee still passes after it rises by half
		const estimatedL1 = (l1Gas * 2n * 125n) / (3n * 100n);
		expect(
			await outcome(staticOnly.preVerificationGas + estimatedL1),
		).not.toMatch(/preVerificationGas is not enough/);
		subject.stop();
	});
});

describe("legacy-priced chains", () => {
	it("refuses an operation whose priority fee is below its max fee, which a legacy transaction would pay in full", async () => {
		const request = vi.fn(async () => undefined);
		const estimateGas = vi.fn(async () => 100_000n);
		const subject = submitter({
			getBlock: (async () => ({ baseFeePerGas: null })) as never,
			estimateGas,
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
		// refused at precheck, before a lane is taken and the operation simulated
		expect(estimateGas).not.toHaveBeenCalled();
		expect(request).not.toHaveBeenCalled();
		subject.stop();
	});
});

describe("revert ban", () => {
	it("refuses a sender whose handleOps passed simulation and reverted on chain, without simulating it again", async () => {
		let simulations = 0;
		const subject = submitter({
			getBlock: (async () => ({ baseFeePerGas: 1n })) as never,
			estimateMaxPriorityFeePerGas: async () => 1n,
			estimateGas: async () => {
				simulations++;
				return 100_000n;
			},
			getTransactionCount: async () => 0,
			getBalance: async () => 10n ** 18n,
			// the replay passes: the operation behaves differently on chain, which is the sender's doing
			call: (async () => ({ data: "0x" })) as never,
			// every transaction is accepted and mined without a UserOperationEvent: a revert
			request: (async ({ method }: { method: string }) =>
				method === "eth_getTransactionReceipt"
					? { logs: [], blockNumber: "0x1", from: executors[0].address }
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

describe("ban for an on-chain revert", () => {
	const failedOp = (reason: string): Hex =>
		encodeErrorResult({
			abi: entryPoint09Abi,
			errorName: "FailedOp",
			args: [0n, reason],
		});
	const sponsor = "0x00000000000000000000000000000000000beef1" as const;
	const op = (
		sender: `0x${string}`,
		nonce: bigint,
		paymaster?: `0x${string}`,
	): UserOp => ({
		sender,
		nonce,
		callData: "0x",
		callGasLimit: 100_000n,
		verificationGasLimit: 100_000n,
		preVerificationGas: 200_000n,
		maxFeePerGas: 2n,
		maxPriorityFeePerGas: 1n,
		signature: "0x",
		...(paymaster
			? {
					paymaster,
					paymasterData: "0x",
					paymasterVerificationGasLimit: 50_000n,
					paymasterPostOpGasLimit: 50_000n,
				}
			: {}),
	});
	/** Every handleOps is mined without a UserOperationEvent; replaying it reverts with `reason`. */
	const revertingNode = (reason: string, counts: { simulations: number }) => ({
		getBlock: (async () => ({ baseFeePerGas: 1n })) as never,
		estimateMaxPriorityFeePerGas: async () => 1n,
		estimateGas: async () => {
			counts.simulations++;
			return 100_000n;
		},
		getTransactionCount: async () => 0,
		getBalance: async () => 10n ** 18n,
		call: (async () => {
			throw Object.assign(new Error("execution reverted"), {
				data: failedOp(reason),
			});
		}) as never,
		request: (async ({ method }: { method: string }) =>
			method === "eth_getTransactionReceipt"
				? {
						logs: [],
						blockNumber: "0x1",
						from: executors[0].address,
					}
				: null) as never,
	});

	it("blames the paymaster, not the sender, for a paymaster's validation failing on chain", async () => {
		const counts = { simulations: 0 };
		const subject = submitter(
			revertingNode("AA33 reverted", counts),
			"default",
			{
				pollIntervalMs: 20,
			},
		);
		const alice = "0x000000000000000000000000000000000000a11c" as const;
		const bob = "0x0000000000000000000000000000000000000b0b" as const;
		const first = await subject.send(op(alice, 0n, sponsor));
		await expect
			.poll(() => subject.get(first)?.status, { timeout: 4_000 })
			.toBe("failed");
		await expect(subject.send(op(bob, 0n, sponsor))).rejects.toMatchObject({
			code: ERROR_CODES.banned,
			message: expect.stringContaining(`paymaster ${sponsor}`),
		});
		expect(counts.simulations).toBe(1);
		// the sender itself is not refused
		await expect(subject.send(op(alice, 1n))).resolves.toMatch(/^0x/);
		expect(counts.simulations).toBe(2);
		subject.stop();
	});

	it("never bans the deployment's own paymaster, whose reverts are only logged", async () => {
		const counts = { simulations: 0 };
		const subject = submitter(
			revertingNode("AA31 paymaster deposit too low", counts),
			"default",
			{
				pollIntervalMs: 20,
				// configured checksummed, used lower-case: the same paymaster
				trustedPaymasters: ["0x00000000000000000000000000000000000bEEf1"],
			},
		);
		const alice = "0x000000000000000000000000000000000000a11c" as const;
		const bob = "0x0000000000000000000000000000000000000b0b" as const;
		const first = await subject.send(op(alice, 0n, sponsor));
		await expect
			.poll(() => subject.get(first)?.status, { timeout: 4_000 })
			.toBe("failed");
		// neither the trusted paymaster nor the sender, which the revert did not name, is refused
		await expect(subject.send(op(bob, 0n, sponsor))).resolves.toMatch(/^0x/);
		await expect(subject.send(op(alice, 1n, sponsor))).resolves.toMatch(/^0x/);
		expect(counts.simulations).toBe(3);
		subject.stop();
	});

	it("never bans the deployment's own factory, which every account creation uses", async () => {
		const factory = "0x00000000000000000000000000000000000fac70" as const;
		const creating = (sender: `0x${string}`): UserOp => ({
			...op(sender, 0n),
			factory,
			factoryData: "0x",
		});
		const alice = "0x000000000000000000000000000000000000a11c" as const;
		const bob = "0x0000000000000000000000000000000000000b0b" as const;
		for (const [trustedFactories, refused] of [
			[[], true],
			[["0x00000000000000000000000000000000000FAc70"], false],
		] as const) {
			const counts = { simulations: 0 };
			const subject = submitter(
				revertingNode("AA13 initCode failed or OOG", counts),
				"default",
				{ pollIntervalMs: 20, trustedFactories: [...trustedFactories] },
			);
			const first = await subject.send(creating(alice));
			await expect
				.poll(() => subject.get(first)?.status, { timeout: 4_000 })
				.toBe("failed");
			const next = subject.send(creating(bob));
			if (refused)
				await expect(next).rejects.toMatchObject({
					code: ERROR_CODES.banned,
					message: expect.stringContaining(`factory ${factory}`),
				});
			else await expect(next).resolves.toMatch(/^0x/);
			subject.stop();
		}
	});

	it("refuses an operation whose paymaster was banned while it waited for a lane", async () => {
		const counts = { simulations: 0 };
		let mined = false;
		const subject = submitter(
			{
				...revertingNode("AA33 reverted", counts),
				// the first handleOps stays unmined, holding the only lane, until the second operation waits
				request: (async ({ method }: { method: string }) =>
					method === "eth_getTransactionReceipt" && mined
						? { logs: [], blockNumber: "0x1", from: executors[0].address }
						: null) as never,
			},
			"default",
			{ pollIntervalMs: 20, executors: [executors[0]] },
		);
		const alice = "0x000000000000000000000000000000000000a11c" as const;
		const bob = "0x0000000000000000000000000000000000000b0b" as const;
		const first = await subject.send(op(alice, 0n, sponsor));
		const second = subject.send(op(bob, 0n, sponsor));
		// bob is past the first ban check and queued for the lane alice holds
		await new Promise((resolve) => setTimeout(resolve, 50));
		expect(counts.simulations).toBe(1);
		mined = true;
		await expect(second).rejects.toMatchObject({
			code: ERROR_CODES.banned,
			message: expect.stringContaining(`paymaster ${sponsor}`),
		});
		expect(subject.get(first)?.status).toBe("failed");
		// not simulated, let alone broadcast
		expect(counts.simulations).toBe(1);
		subject.stop();
	});

	it("bans nobody when the node cannot replay the revert", async () => {
		const counts = { simulations: 0 };
		let replays = 0;
		const subject = submitter(
			{
				...revertingNode("unused", counts),
				call: (async () => {
					replays++;
					throw new Error("header not found");
				}) as never,
			},
			"default",
			{ pollIntervalMs: 20 },
		);
		const sender = "0x000000000000000000000000000000000000dEaD" as const;
		const first = await subject.send(op(sender, 0n));
		await expect
			.poll(() => subject.get(first)?.status, { timeout: 4_000 })
			.toBe("failed");
		// asked more than once before giving up on a verdict
		expect(replays).toBe(3);
		await expect(subject.send(op(sender, 1n))).resolves.toMatch(/^0x/);
		subject.stop();
	});

	it("blames nobody for a nonce race, where the same operation landed elsewhere first", async () => {
		const counts = { simulations: 0 };
		const subject = submitter(
			revertingNode("AA25 invalid account nonce", counts),
			"default",
			{ pollIntervalMs: 20 },
		);
		const sender = "0x000000000000000000000000000000000000dEaD" as const;
		const first = await subject.send(op(sender, 0n));
		await expect
			.poll(() => subject.get(first)?.status, { timeout: 4_000 })
			.toBe("failed");
		await expect(subject.send(op(sender, 1n))).resolves.toMatch(/^0x/);
		expect(counts.simulations).toBe(2);
		subject.stop();
	});

	it("maps the EntryPoint's reason codes to the entity they name", () => {
		const factory = "0x00000000000000000000000000000000000fac70" as const;
		const sender = "0x000000000000000000000000000000000000dEaD" as const;
		const full = { sender, factory, paymaster: sponsor };
		const failed = (reason: string) => ({ kind: "failed-op" as const, reason });
		expect(entityAtFault(full, failed("AA13 initCode failed or OOG"))).toEqual({
			entity: "factory",
			address: factory,
		});
		expect(
			entityAtFault(full, failed("AA31 paymaster deposit too low")),
		).toEqual({ entity: "paymaster", address: sponsor });
		expect(entityAtFault(full, failed("AA24 signature error"))).toEqual({
			entity: "sender",
			address: sender,
		});
		expect(entityAtFault(full, failed("AA25 invalid account nonce"))).toBe(
			undefined,
		);
		// a revert with no FailedOp reason (a replay that passes is `undefined`) stays with the sender
		expect(
			entityAtFault(full, { kind: "other", message: "reverted with 0x" }),
		).toEqual({ entity: "sender", address: sender });
		expect(entityAtFault(full, failed("AA95 out of gas"))).toBe(undefined);
		expect(
			entityAtFault(full, failed("AA93 invalid paymasterAndData")),
		).toEqual({ entity: "sender", address: sender });
		// without a paymaster or factory to blame, and when the replay names nobody, the sender
		expect(entityAtFault({ sender }, failed("AA33 reverted"))).toEqual({
			entity: "sender",
			address: sender,
		});
		expect(entityAtFault({ sender }, undefined)).toEqual({
			entity: "sender",
			address: sender,
		});
	});
});

describe("an operation not mined in time", () => {
	it("is sent again at its own fees at each timeout, and cancelled only after maxReplacements of them", async () => {
		const sent: Hex[] = [];
		const statusAtSend: Array<string | undefined> = [];
		let opHash: Hex | undefined;
		const market = { maxFeePerGas: 50n, maxPriorityFeePerGas: 10n };
		const subject = submitter(
			{
				getBlock: (async () => ({ baseFeePerGas: 1n })) as never,
				estimateMaxPriorityFeePerGas: async () => 1n,
				estimateGas: async () => 100_000n,
				estimateFeesPerGas: (async () => market) as never,
				getTransactionCount: async () => 0,
				getBalance: async () => 10n ** 18n,
				request: (async ({
					method,
					params,
				}: {
					method: string;
					params: [Hex];
				}) => {
					if (method === "eth_sendRawTransaction") {
						statusAtSend.push(opHash && subject.get(opHash)?.status);
						if (sent.includes(params[0])) throw new Error("already known");
						sent.push(params[0]);
					}
					return null;
				}) as never,
			},
			"default",
			{ resubmitTimeoutMs: 60, pollIntervalMs: 10, maxReplacements: 2 },
		);
		const op: UserOp = {
			sender: "0x000000000000000000000000000000000000dEaD",
			nonce: 0n,
			callData: "0x",
			callGasLimit: 100_000n,
			verificationGasLimit: 100_000n,
			preVerificationGas: 200_000n,
			maxFeePerGas: 2n,
			maxPriorityFeePerGas: 1n,
			signature: "0x",
		};
		opHash = await subject.send(op);
		await expect
			.poll(() => subject.get(opHash as Hex)?.status, { timeout: 4_000 })
			.toBe("failed");
		// the first send, the same transaction twice more (never above the operation's fees),
		// then the cancellation at the market
		expect(statusAtSend).toEqual([
			undefined,
			"submitted",
			"submitted",
			"failed",
		]);
		expect(sent).toHaveLength(2);
		const [handleOps, cancellation] = sent.map((raw) => parseTransaction(raw));
		expect(handleOps.maxFeePerGas).toBe(op.maxFeePerGas);
		expect(handleOps.maxPriorityFeePerGas).toBe(op.maxPriorityFeePerGas);
		expect(cancellation.to).toBe(executors[0].address.toLowerCase());
		expect(cancellation.maxFeePerGas).toBe(market.maxFeePerGas);
		expect(subject.get(opHash)?.transactions).toHaveLength(1);
		subject.stop();
	});
});

describe("least priority fee", () => {
	const op = (fees: {
		maxFeePerGas: bigint;
		maxPriorityFeePerGas: bigint;
	}): UserOp => {
		const unsized: UserOp = {
			sender: "0xd6120f4D7a2b48735EFFc7eA0731cB18B3a25A98",
			nonce: 0n,
			callData: "0xb61d27f6",
			callGasLimit: 100_000n,
			verificationGasLimit: 100_000n,
			preVerificationGas: 0n,
			signature: `0x${"ab".repeat(65)}`,
			...fees,
		};
		return {
			...unsized,
			preVerificationGas: staticPreVerificationGas(unsized, "exact"),
		};
	};
	/** A node whose tip (or legacy gas price) is 1 gwei; the simulation is counted and refused. */
	const node = (
		baseFeePerGas: bigint | null,
		counts: { simulations: number },
	) => ({
		getBlock: (async () => ({ baseFeePerGas })) as never,
		estimateMaxPriorityFeePerGas: async () => 1_000_000_000n,
		getGasPrice: async () => 1_000_000_000n,
		estimateGas: async () => {
			counts.simulations++;
			throw new Error("simulation reached");
		},
	});
	const outcome = (promise: Promise<unknown>) =>
		promise.then(
			() => "",
			(caught: unknown) => (caught as Error).message,
		);

	it("refuses a tip below the configured share of the market's, before simulating it", async () => {
		const counts = { simulations: 0 };
		const subject = submitter(node(1_000_000_000n, counts));
		expect(
			await outcome(
				subject.send(
					op({ maxFeePerGas: 3_000_000_000n, maxPriorityFeePerGas: 1n }),
				),
			),
		).toMatch(
			/maxPriorityFeePerGas must be at least 500000000, 50% of the chain's current priority fee 1000000000/,
		);
		expect(counts.simulations).toBe(0);
		// exactly half the market's tip is enough
		expect(
			await outcome(
				subject.send(
					op({
						maxFeePerGas: 3_000_000_000n,
						maxPriorityFeePerGas: 500_000_000n,
					}),
				),
			),
		).not.toMatch(/maxPriorityFeePerGas must be at least/);
		expect(counts.simulations).toBe(1);
		subject.stop();
	});

	it("refuses a max fee that leaves less than the least tip above the base fee", async () => {
		const counts = { simulations: 0 };
		const subject = submitter(node(1_000_000_000n, counts));
		// a full tip on paper, but only 0.1 gwei of it fits under the max fee
		expect(
			await outcome(
				subject.send(
					op({
						maxFeePerGas: 1_100_000_000n,
						maxPriorityFeePerGas: 1_000_000_000n,
					}),
				),
			),
		).toMatch(
			/maxFeePerGas must be at least 1500000000, the current base fee 1000000000 plus the least priority fee 500000000/,
		);
		expect(counts.simulations).toBe(0);
		// the base fee plus exactly the least tip is enough
		expect(
			await outcome(
				subject.send(
					op({
						maxFeePerGas: 1_500_000_000n,
						maxPriorityFeePerGas: 1_000_000_000n,
					}),
				),
			),
		).toMatch(/simulation reached/);
		expect(counts.simulations).toBe(1);
		subject.stop();
	});

	it("compares a legacy chain's fee with its gas price, and is off at 0%", async () => {
		const counts = { simulations: 0 };
		const legacy = submitter(node(null, counts));
		const cheap = {
			maxFeePerGas: 400_000_000n,
			maxPriorityFeePerGas: 400_000_000n,
		};
		expect(await outcome(legacy.send(op(cheap)))).toMatch(
			/at least 500000000, 50% of the chain's current gas price/,
		);
		legacy.stop();
		const off = submitter(node(null, counts), "default", {
			minPriorityFeePercent: 0,
		});
		expect(await outcome(off.send(op(cheap)))).not.toMatch(
			/maxPriorityFeePerGas must be at least/,
		);
		off.stop();
	});
});
