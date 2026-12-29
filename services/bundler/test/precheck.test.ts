import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { describe, expect, it } from "vitest";
import {
	handleOpsGasFloor,
	INNER_GAS_OVERHEAD,
	innerCallGas,
} from "../src/entrypoint.js";
import { ERROR_CODES, RpcError } from "../src/errors.js";
import { createLanes } from "../src/lanes.js";
import {
	checkFeesAgainstBaseFee,
	checkGasLimits,
	checkPreVerificationGas,
	checkPriorityFee,
} from "../src/precheck.js";

/** The pure rules of the pre-check, and the gas floor of a handleOps transaction. */

const refusal = (run: () => void): RpcError => {
	try {
		run();
	} catch (error) {
		expect(error).toBeInstanceOf(RpcError);
		return error as RpcError;
	}
	throw new Error("expected a refusal");
};

describe("gas limits", () => {
	it("refuses a verification gas limit under 10000 and a preVerificationGas of 0", () => {
		expect(
			refusal(() =>
				checkGasLimits({
					verificationGasLimit: 9_999n,
					preVerificationGas: 1n,
				}),
			),
		).toMatchObject({
			code: ERROR_CODES.invalidParams,
			message: "verificationGasLimit must be at least 10000",
		});
		expect(
			refusal(() =>
				checkGasLimits({
					verificationGasLimit: 10_000n,
					preVerificationGas: 0n,
				}),
			),
		).toMatchObject({
			code: ERROR_CODES.invalidParams,
			message: "user operation gas limits must be larger than 0",
		});
		expect(() =>
			checkGasLimits({ verificationGasLimit: 10_000n, preVerificationGas: 1n }),
		).not.toThrow();
	});

	it("refuses a preVerificationGas below what is required, and names both figures", () => {
		expect(
			refusal(() =>
				checkPreVerificationGas({ preVerificationGas: 49_999n }, 50_000n),
			),
		).toMatchObject({
			code: ERROR_CODES.validationReverted,
			message: "preVerificationGas is not enough, required: 50000, got: 49999",
		});
		expect(() =>
			checkPreVerificationGas({ preVerificationGas: 50_000n }, 50_000n),
		).not.toThrow();
	});
});

describe("fees against the base fee", () => {
	it("on a chain without a base fee, wants the priority fee to equal the max fee", () => {
		for (const baseFee of [null, undefined])
			expect(
				refusal(() =>
					checkFeesAgainstBaseFee(
						{ maxFeePerGas: 10n, maxPriorityFeePerGas: 9n },
						baseFee,
					),
				),
			).toMatchObject({
				code: ERROR_CODES.invalidParams,
				message:
					"maxPriorityFeePerGas must equal maxFeePerGas on a chain without a base fee (current maxFeePerGas: 10, maxPriorityFeePerGas: 9)",
			});
		expect(() =>
			checkFeesAgainstBaseFee(
				{ maxFeePerGas: 10n, maxPriorityFeePerGas: 10n },
				null,
			),
		).not.toThrow();
	});

	it("refuses a max fee below the base fee, and accepts one equal to it", () => {
		expect(
			refusal(() =>
				checkFeesAgainstBaseFee(
					{ maxFeePerGas: 99n, maxPriorityFeePerGas: 1n },
					100n,
				),
			),
		).toMatchObject({
			code: ERROR_CODES.invalidParams,
			message: "maxFeePerGas must be at least 100 (current maxFeePerGas: 99)",
		});
		expect(() =>
			checkFeesAgainstBaseFee(
				{ maxFeePerGas: 100n, maxPriorityFeePerGas: 1n },
				100n,
			),
		).not.toThrow();
		// A base fee of 0 is a base fee: the legacy rule does not apply.
		expect(() =>
			checkFeesAgainstBaseFee(
				{ maxFeePerGas: 5n, maxPriorityFeePerGas: 1n },
				0n,
			),
		).not.toThrow();
	});
});

describe("priority fee against the market", () => {
	it("refuses a tip below the share of the market's priority fee", () => {
		expect(
			refusal(() =>
				checkPriorityFee(
					{ maxFeePerGas: 1_000n, maxPriorityFeePerGas: 49n },
					100n,
					100n,
					50,
				),
			),
		).toMatchObject({
			code: ERROR_CODES.invalidParams,
			message:
				"maxPriorityFeePerGas must be at least 50, 50% of the chain's current priority fee 100 (current maxPriorityFeePerGas: 49)",
		});
	});

	it("names the gas price on a chain without a base fee", () => {
		expect(
			refusal(() =>
				checkPriorityFee(
					{ maxFeePerGas: 10n, maxPriorityFeePerGas: 10n },
					null,
					100n,
					50,
				),
			).message,
		).toBe(
			"maxPriorityFeePerGas must be at least 50, 50% of the chain's current gas price 100 (current maxPriorityFeePerGas: 10)",
		);
	});

	it("refuses a max fee that leaves less than the least tip above the base fee", () => {
		expect(
			refusal(() =>
				checkPriorityFee(
					{ maxFeePerGas: 149n, maxPriorityFeePerGas: 60n },
					100n,
					100n,
					50,
				),
			).message,
		).toBe(
			"maxFeePerGas must be at least 150, the current base fee 100 plus the least priority fee 50 (current maxFeePerGas: 149)",
		);
		expect(() =>
			checkPriorityFee(
				{ maxFeePerGas: 150n, maxPriorityFeePerGas: 50n },
				100n,
				100n,
				50,
			),
		).not.toThrow();
	});
});

describe("handleOps gas", () => {
	const op = {
		callGasLimit: 100_000n,
		paymasterPostOpGasLimit: 50_000n,
		verificationGasLimit: 200_000n,
		paymasterVerificationGasLimit: 30_000n,
		preVerificationGas: 60_000n,
	};

	it("grosses the execution limits and the inner overhead up by 64/63", () => {
		expect(INNER_GAS_OVERHEAD).toBe(10_000n);
		expect(innerCallGas(op)).toBe((160_000n * 64n) / 63n);
		expect(innerCallGas({ callGasLimit: 100_000n })).toBe(
			(110_000n * 64n) / 63n,
		);
	});

	it("floors a handleOps transaction at the inner call's gas plus every other limit", () => {
		expect(handleOpsGasFloor(op)).toBe(
			(160_000n * 64n) / 63n + 200_000n + 30_000n + 60_000n,
		);
		// Without a paymaster, its limits count for nothing.
		expect(
			handleOpsGasFloor({
				callGasLimit: 100_000n,
				verificationGasLimit: 200_000n,
				preVerificationGas: 60_000n,
			}),
		).toBe((110_000n * 64n) / 63n + 200_000n + 60_000n);
	});
});

describe("executor lanes", () => {
	const [first, second] = [generatePrivateKey(), generatePrivateKey()].map(
		(key) => privateKeyToAccount(key),
	);

	it("hands out idle lanes in order, and a released lane to whoever waits first", async () => {
		const lanes = createLanes([first, second]);
		expect(lanes.busy(first)).toBe(false);
		expect(lanes.since(first.address)).toBeUndefined();

		expect(await lanes.acquire()).toBe(first);
		expect(await lanes.acquire()).toBe(second);
		expect(lanes.busy(first)).toBe(true);
		expect(lanes.since(first.address)).toBeTypeOf("number");

		let handed: unknown;
		const waiter = lanes.acquire().then((executor) => {
			handed = executor;
		});
		await Promise.resolve();
		expect(handed).toBeUndefined();

		// Released to the waiter: the lane never reads as idle in between.
		lanes.release(second);
		await waiter;
		expect(handed).toBe(second);
		expect(lanes.busy(second)).toBe(true);

		lanes.release(second);
		expect(lanes.busy(second)).toBe(false);
		expect(lanes.since(second.address)).toBeUndefined();
	});
});
