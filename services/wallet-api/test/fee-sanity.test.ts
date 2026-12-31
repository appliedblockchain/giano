import { gianoSmartWalletAbi } from "@appliedblockchain/giano-contracts";
import { encodeFunctionData, type Hex, size } from "viem";
import { describe, expect, it } from "vitest";
// giano-bundler's own figure, to hold the bound against: the two live in different services, and a
// change to the bundler's formula must fail here rather than refuse honest wallets in production.
import { staticPreVerificationGas } from "../../bundler/src/pvg.js";
import {
	createChainFees,
	type FeeClient,
	type LiveFees,
} from "../src/services/chain-fees.js";
import {
	feeSanityFailures,
	PAYMASTER_AND_DATA_BYTES,
	preVerificationGasFailure,
	SIGNATURE_BYTES_BOUND,
	staticPreVerificationGasBound,
} from "../src/services/fee-sanity.js";
import {
	encodePaymasterAndData,
	encodeStubPaymasterData,
} from "../src/services/paymaster-contract.js";

const GWEI = 1_000_000_000n;
/** The defaults (config.ts). */
const DEFAULTS = {
	marginPercent: 500n,
	minPriorityFeePerGasCapWei: 1_000_000n,
};
const options = {
	marginPercent: DEFAULTS.marginPercent,
	minPriorityFeeCapWei: DEFAULTS.minPriorityFeePerGasCapWei,
};
const eip1559 = (
	baseFeePerGas: bigint,
	priorityFeePerGas: bigint,
): LiveFees => ({
	kind: "eip1559",
	baseFeePerGas,
	priorityFeePerGas,
});
/** What viem's estimateFeesPerGas gives a wallet that saw this base fee and tip suggestion. */
const viemFees = (baseFee: bigint, tip: bigint) => ({
	maxFeePerGas: (baseFee * 12n) / 10n + tip,
	maxPriorityFeePerGas: tip,
});
const passes = (
	fees: { maxFeePerGas: bigint; maxPriorityFeePerGas: bigint },
	live: LiveFees,
) => feeSanityFailures(fees, live, options).length === 0;

describe("feeSanityFailures", () => {
	describe("with the default margin and floor, honest wallets pass", () => {
		// [chain, base fee, suggested tip]: realistic orders of magnitude, not live readings.
		const chains: [string, bigint, bigint][] = [
			["Ethereum, busy", 60n * GWEI, 2n * GWEI],
			["Ethereum, quiet", GWEI / 2n, GWEI / 100n],
			["Sepolia", 15n * GWEI, GWEI],
			["Base", 5_000_000n, 1_000_000n],
			["OP Mainnet, tip of 1 wei", 100_000n, 1n],
			["an OP Stack chain with no tip", 252n, 0n],
			["a devnet at anvil's base-fee floor", 7n, GWEI],
		];
		for (const [name, base, tip] of chains) {
			it(name, () => {
				const live = eip1559(base, tip);
				// read from the same node at the same moment
				expect(passes(viemFees(base, tip), live)).toBe(true);
				// the wallet read ten Ethereum blocks ago, and the base fee fell 12.5% in each since
				const before = (base * 1000n) / 263n;
				expect(passes(viemFees(before, tip), live)).toBe(true);
				// or rose 12.5% in each of four
				expect(passes(viemFees((base * 100n) / 160n, tip), live)).toBe(true);
				// the suggestion was five times higher when the wallet read it
				expect(passes(viemFees(base, tip * 5n), live)).toBe(true);
				// wallet-kit after a failed fee read: the gas price in both fields
				expect(
					passes(
						{ maxFeePerGas: base + tip, maxPriorityFeePerGas: base + tip },
						live,
					),
				).toBe(true);
			});
		}

		it("a tip up to the floor passes where the node suggests none", () => {
			const live = eip1559(5_000_000n, 0n);
			expect(passes(viemFees(5_000_000n, 1_000_000n), live)).toBe(true);
			expect(passes(viemFees(5_000_000n, 1_000_001n), live)).toBe(false);
		});
	});

	it("bounds the priority fee by the margin on the suggestion, or the floor", () => {
		const live = eip1559(20n * GWEI, GWEI / 20n);
		const at = (tip: bigint) =>
			feeSanityFailures(
				{ maxFeePerGas: 50n * GWEI, maxPriorityFeePerGas: tip },
				live,
				options,
			);
		expect(at(GWEI / 4n)).toEqual([]);
		expect(at(GWEI / 4n + 1n)).toEqual([
			"maxPriorityFeePerGas 250000001 > 250000000, the bound from the chain's suggested priority fee 50000000",
		]);
		// the floor decides where five times the suggestion is below it
		expect(
			feeSanityFailures(
				{ maxFeePerGas: 50n * GWEI, maxPriorityFeePerGas: 2n * GWEI },
				live,
				{ marginPercent: 500n, minPriorityFeeCapWei: 2n * GWEI },
			),
		).toEqual([]);
	});

	it("bounds the max fee by the margin on the base fee plus the priority bound", () => {
		const live = eip1559(20n * GWEI, GWEI / 20n);
		const bound = 100n * GWEI + GWEI / 4n;
		const at = (maxFeePerGas: bigint) =>
			feeSanityFailures(
				{ maxFeePerGas, maxPriorityFeePerGas: 0n },
				live,
				options,
			);
		expect(at(bound)).toEqual([]);
		expect(at(bound + 1n)).toHaveLength(1);
		expect(at(bound + 1n)[0]).toContain("maxFeePerGas");
	});

	it("reports both bounds when both are exceeded", () => {
		expect(
			feeSanityFailures(
				{ maxFeePerGas: 300n * GWEI, maxPriorityFeePerGas: 20n * GWEI },
				eip1559(20n * GWEI, GWEI / 20n),
				options,
			),
		).toHaveLength(2);
	});

	it("accepts a priority fee over its bound only while the max fee keeps the bundler's take within it", () => {
		const base = 20n * GWEI;
		const live = eip1559(base, GWEI / 20n);
		const tipBound = GWEI / 4n;
		const huge = 100n * GWEI;
		expect(
			passes(
				{ maxFeePerGas: base + tipBound, maxPriorityFeePerGas: huge },
				live,
			),
		).toBe(true);
		expect(
			passes(
				{ maxFeePerGas: base + tipBound + 1n, maxPriorityFeePerGas: huge },
				live,
			),
		).toBe(false);
	});

	it("signs no fee at all on a chain whose node reports no charge, floor or not", () => {
		const live = eip1559(0n, 0n);
		expect(passes({ maxFeePerGas: 0n, maxPriorityFeePerGas: 0n }, live)).toBe(
			true,
		);
		expect(passes({ maxFeePerGas: 1n, maxPriorityFeePerGas: 0n }, live)).toBe(
			false,
		);
		expect(passes({ maxFeePerGas: 1n, maxPriorityFeePerGas: 1n }, live)).toBe(
			false,
		);
		// a base fee of 0 with a suggested tip is a chain that charges the tip
		expect(passes(viemFees(0n, 1_000n), eip1559(0n, 1_000n))).toBe(true);
	});

	it("holds both fields to the margin on the gas price on a chain with no base fee", () => {
		const live: LiveFees = { kind: "legacy", gasPrice: 2n * GWEI };
		const both = (value: bigint) => ({
			maxFeePerGas: value,
			maxPriorityFeePerGas: value,
		});
		expect(passes(both(2n * GWEI), live)).toBe(true);
		expect(passes(both(10n * GWEI), live)).toBe(true);
		expect(
			feeSanityFailures(both(10n * GWEI + 1n), live, options),
		).toHaveLength(2);
		// a gas price of 0 is a chain that charges nothing
		expect(passes(both(1n), { kind: "legacy", gasPrice: 0n })).toBe(false);
	});

	it("has nothing to say about a max fee of 0", () => {
		expect(
			feeSanityFailures(
				{ maxFeePerGas: 0n, maxPriorityFeePerGas: 5n * GWEI },
				eip1559(20n * GWEI, GWEI),
				options,
			),
		).toEqual([]);
	});
});

describe("the preVerificationGas bound", () => {
	const TOKEN = "0x3333333333333333333333333333333333333333";
	const execute = (data: Hex) =>
		encodeFunctionData({
			abi: gianoSmartWalletAbi,
			functionName: "execute",
			args: [TOKEN, 0n, data],
		});
	const paymasterData = encodeStubPaymasterData({
		tenantId: `0x${"11".repeat(16)}`,
		validUntil: 1_800_000_000,
		validAfter: 0,
		feeWei: 10n ** 14n,
		signer: `0x${"22".repeat(20)}`,
	});

	it("sizes paymasterAndData as this service issues it", () => {
		expect(
			size(
				encodePaymasterAndData({
					paymaster: `0x${"44".repeat(20)}`,
					paymasterVerificationGasLimit: 150_000n,
					paymasterPostOpGasLimit: 100_000n,
					paymasterData,
				}),
			),
		).toBe(PAYMASTER_AND_DATA_BYTES);
	});

	// giano-bundler answers 110% of its static figure on a chain with no L1 data fee
	// (services/bundler/src/estimator.ts). Every byte 0xff is the worst case for calldata gas.
	const bundlerAsks = (op: {
		callData: Hex;
		factory?: Hex;
		factoryData?: Hex;
		signatureBytes: number;
	}) =>
		(staticPreVerificationGas(
			{
				sender: `0x${"ff".repeat(20)}`,
				nonce: 2n ** 200n,
				callData: op.callData,
				callGasLimit: 5_000_000n,
				verificationGasLimit: 5_000_000n,
				preVerificationGas: 10_000_000n,
				maxFeePerGas: 500n * GWEI,
				maxPriorityFeePerGas: 500n * GWEI,
				signature: `0x${"ff".repeat(op.signatureBytes)}`,
				...(op.factory
					? { factory: op.factory, factoryData: op.factoryData ?? "0x" }
					: {}),
				paymaster: `0x${"ff".repeat(20)}`,
				paymasterVerificationGasLimit: 1_000_000n,
				paymasterPostOpGasLimit: 1_000_000n,
				paymasterData: `0x${"ff".repeat(size(paymasterData))}`,
			} as never,
			"estimate",
		) *
			110n) /
		100n;

	const shapes: [
		string,
		{ callData: Hex; factory?: Hex; factoryData?: Hex },
	][] = [
		["a token transfer", { callData: execute(`0xa9059cbb${"ff".repeat(64)}`) }],
		["empty calldata", { callData: "0x" }],
		["31 bytes of calldata", { callData: `0x${"ff".repeat(31)}` }],
		["48 KiB of calldata", { callData: `0x${"ff".repeat(48 * 1024)}` }],
		[
			"a deployment with the first operation",
			{
				callData: execute("0x"),
				factory: `0x${"ff".repeat(20)}`,
				factoryData: `0x${"ff".repeat(260)}`,
			},
		],
	];
	for (const [name, shape] of shapes) {
		it(`covers what giano-bundler asks at the smallest margin allowed (110%): ${name}`, () => {
			const op = {
				callData: shape.callData,
				factoryData: shape.factoryData,
				hasFactory: shape.factory !== undefined,
			};
			// Giano's WebAuthn stub signature is 608 bytes; the bound leaves room for 2048.
			for (const signatureBytes of [65, 608, SIGNATURE_BYTES_BOUND])
				expect(
					preVerificationGasFailure(
						{
							...op,
							preVerificationGas: bundlerAsks({ ...shape, signatureBytes }),
						},
						110n,
					),
				).toBeUndefined();
		});
	}

	it("leaves a token transfer three times what giano-bundler asks, at the default margin", () => {
		const callData = execute(
			`0xa9059cbb${"00".repeat(12)}${"ab".repeat(20)}${"00".repeat(31)}05`,
		);
		const asked = bundlerAsks({ callData, signatureBytes: 608 });
		const bound = staticPreVerificationGasBound({
			callData,
			hasFactory: false,
		});
		// The figures the config comment quotes.
		expect(asked).toBe(77_378n);
		expect(bound).toBe(122_892n);
		expect(bound * 2n).toBeGreaterThan(asked * 3n);
	});

	it("grows with the signed calldata, and with nothing the client could add afterwards", () => {
		const small = staticPreVerificationGasBound({
			callData: "0x",
			hasFactory: false,
		});
		const large = staticPreVerificationGasBound({
			callData: `0x${"00".repeat(3200)}`,
			hasFactory: false,
		});
		// 3200 bytes at 16 gas, and 100 words at 4
		expect(large - small).toBe(3200n * 16n + 400n);
	});

	it("refuses above the margin on the bound, and not at it", () => {
		const op = { callData: execute("0xa9059cbb"), hasFactory: false };
		const bound = staticPreVerificationGasBound(op) * 2n;
		expect(
			preVerificationGasFailure({ ...op, preVerificationGas: bound }, 200n),
		).toBeUndefined();
		expect(
			preVerificationGasFailure(
				{ ...op, preVerificationGas: bound + 1n },
				200n,
			),
		).toContain("preVerificationGas");
	});
});

describe("createChainFees", () => {
	const fakeClient = (answers: {
		baseFeePerGas?: bigint | null;
		tip?: bigint | Error;
		gasPrice?: bigint | Error;
		block?: Error;
	}) => {
		const calls = { block: 0, tip: 0, gasPrice: 0 };
		const client: FeeClient = {
			getBlock: async () => {
				calls.block += 1;
				if (answers.block) throw answers.block;
				return { baseFeePerGas: answers.baseFeePerGas };
			},
			getGasPrice: async () => {
				calls.gasPrice += 1;
				if (answers.gasPrice instanceof Error) throw answers.gasPrice;
				return answers.gasPrice ?? 0n;
			},
			request: async () => {
				calls.tip += 1;
				if (answers.tip instanceof Error) throw answers.tip;
				return `0x${(answers.tip ?? 0n).toString(16)}`;
			},
		};
		return { client, calls };
	};

	it("reads the base fee and the node's tip suggestion", async () => {
		const { client, calls } = fakeClient({
			baseFeePerGas: 20n * GWEI,
			tip: GWEI,
		});
		const fees = createChainFees({ client: () => client });
		expect(await fees.read()).toEqual({
			kind: "eip1559",
			baseFeePerGas: 20n * GWEI,
			priorityFeePerGas: GWEI,
		});
		expect(calls).toEqual({ block: 1, tip: 1, gasPrice: 0 });
	});

	it("reads the gas price on a chain with no base fee", async () => {
		for (const baseFeePerGas of [null, undefined]) {
			const { client } = fakeClient({ baseFeePerGas, gasPrice: 3n * GWEI });
			expect(await createChainFees({ client: () => client }).read()).toEqual({
				kind: "legacy",
				gasPrice: 3n * GWEI,
			});
		}
	});

	it("falls back to the gas price above the base fee on a node without eth_maxPriorityFeePerGas", async () => {
		const missing = new Error(
			"the method eth_maxPriorityFeePerGas does not exist",
		);
		const above = fakeClient({
			baseFeePerGas: GWEI,
			tip: missing,
			gasPrice: (GWEI * 3n) / 2n,
		});
		expect(
			await createChainFees({ client: () => above.client }).read(),
		).toEqual({
			kind: "eip1559",
			baseFeePerGas: GWEI,
			priorityFeePerGas: GWEI / 2n,
		});
		const below = fakeClient({
			baseFeePerGas: GWEI,
			tip: missing,
			gasPrice: 1n,
		});
		expect(
			await createChainFees({ client: () => below.client }).read(),
		).toMatchObject({ priorityFeePerGas: 0n });
	});

	it("keeps a reading for the TTL, then reads again", async () => {
		let at = 1_000_000;
		const { client, calls } = fakeClient({ baseFeePerGas: GWEI, tip: 1n });
		const fees = createChainFees({
			client: () => client,
			ttlMs: 5_000,
			now: () => at,
		});
		await fees.read();
		at += 4_999;
		await fees.read();
		expect(calls.block).toBe(1);
		at += 1;
		await fees.read();
		expect(calls.block).toBe(2);
	});

	it("shares one read between the requests that arrive while it is in flight", async () => {
		let release: () => void = () => {};
		const gate = new Promise<void>((resolve) => {
			release = resolve;
		});
		let blocks = 0;
		const client: FeeClient = {
			getBlock: async () => {
				blocks += 1;
				await gate;
				return { baseFeePerGas: GWEI };
			},
			getGasPrice: async () => 0n,
			request: async () => "0x1",
		};
		const fees = createChainFees({ client: () => client });
		const reads = [fees.read(), fees.read(), fees.read()];
		release();
		const results = await Promise.all(reads);
		expect(blocks).toBe(1);
		expect(new Set(results).size).toBe(1);
	});

	it("does not keep a failure: every request that shared the read fails, the next one reads again", async () => {
		const down = new Error("fetch failed: https://rpc.example/v2/SECRET-KEY");
		const answers: Parameters<typeof fakeClient>[0] = { block: down };
		const { client, calls } = fakeClient(answers);
		const fees = createChainFees({ client: () => client });
		const failed = await Promise.allSettled([fees.read(), fees.read()]);
		expect(failed.map((result) => result.status)).toEqual([
			"rejected",
			"rejected",
		]);
		expect(calls.block).toBe(1);

		answers.block = undefined;
		answers.baseFeePerGas = GWEI;
		expect(await fees.read()).toMatchObject({ kind: "eip1559" });
		expect(calls.block).toBe(2);
	});

	it("fails when the node is down, rather than answering a tip of 0", async () => {
		const down = new Error("fetch failed");
		const { client } = fakeClient({
			baseFeePerGas: GWEI,
			tip: down,
			gasPrice: down,
		});
		await expect(createChainFees({ client: () => client }).read()).rejects.toBe(
			down,
		);
	});
});
