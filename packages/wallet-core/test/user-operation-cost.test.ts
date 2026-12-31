import { describe, expect, it } from "vitest";
import {
	checkUserOperationBounds,
	needsUserOperationBounds,
	USER_OPERATION_FEE_FLOOR_WEI,
	USER_OPERATION_FEE_MULTIPLE,
	USER_OPERATION_GAS_BLOCKS,
	UserOperationRequestError,
	userOperationCost,
} from "../src/user-operation-cost";

const PAYMASTER = "0x5555555555555555555555555555555555555555";
const FACTORY = "0x6666666666666666666666666666666666666666";
const GWEI = 1_000_000_000n;

describe("userOperationCost", () => {
	it("adds up the gas the account signs and prices it at maxFeePerGas", () => {
		const cost = userOperationCost({
			callGasLimit: 100_000n,
			verificationGasLimit: "0xdbba0", // 900,000
			preVerificationGas: 50_000,
			maxFeePerGas: "2000000000",
			maxPriorityFeePerGas: GWEI,
		});
		expect(cost.gasLimit).toBe(1_050_000n);
		expect(cost.maxCostWei).toBe(1_050_000n * 2n * GWEI);
		expect(cost).toMatchObject({ payer: "account", maxFeePerGas: 2n * GWEI });
		expect(cost.paymaster).toBeUndefined();
		expect(cost.factory).toBeUndefined();
	});

	it("reads an absent field as zero, as the signer does", () => {
		const cost = userOperationCost({ callData: "0x" });
		expect(cost).toMatchObject({
			gasLimit: 0n,
			maxCostWei: 0n,
			payer: "account",
		});
		expect(needsUserOperationBounds(cost)).toBe(false);
	});

	it("counts the paymaster's gas limits only with a paymaster, which then pays", () => {
		const gas = {
			callGasLimit: 1n,
			verificationGasLimit: 2n,
			preVerificationGas: 3n,
			paymasterVerificationGasLimit: 10n,
			paymasterPostOpGasLimit: 20n,
			maxFeePerGas: 5n,
		};
		expect(userOperationCost(gas)).toMatchObject({
			gasLimit: 6n,
			maxCostWei: 30n,
			payer: "account",
			paymasterVerificationGasLimit: 0n,
		});
		const sponsored = userOperationCost({ ...gas, paymaster: PAYMASTER });
		expect(sponsored).toMatchObject({
			gasLimit: 36n,
			maxCostWei: 180n,
			payer: "paymaster",
			paymaster: PAYMASTER,
		});
		expect(needsUserOperationBounds(sponsored)).toBe(false);
	});

	it("names the factory of an operation that deploys the account", () => {
		expect(userOperationCost({ factory: FACTORY }).factory).toBe(FACTORY);
	});

	it.each([
		["a negative bigint", { maxFeePerGas: -1n }],
		["a negative number", { callGasLimit: -1 }],
		["a fraction", { callGasLimit: 1.5 }],
		["an unsafe number", { preVerificationGas: 2 ** 60 }],
		["a negative string", { maxFeePerGas: "-1" }],
		["text", { verificationGasLimit: "lots" }],
		["an empty string", { maxFeePerGas: "" }],
		["an object", { preVerificationGas: {} }],
		["a boolean", { maxPriorityFeePerGas: true }],
		["a gas limit above uint128", { callGasLimit: 1n << 128n }],
		[
			"a paymaster gas limit that is not a quantity, without a paymaster",
			{ paymasterPostOpGasLimit: "x" },
		],
		["a paymaster that is not an address", { paymaster: "0x1234" }],
		["a paymaster that is not a string", { paymaster: 5 }],
		["a factory that is not an address", { factory: "factory" }],
	])("refuses %s with -32602", (_name, fields) => {
		let thrown: unknown;
		try {
			userOperationCost({ callData: "0x", ...fields });
		} catch (error) {
			thrown = error;
		}
		expect(thrown).toBeInstanceOf(UserOperationRequestError);
		expect((thrown as UserOperationRequestError).code).toBe(-32602);
	});

	it.each([null, undefined, "0x", [], 5])(
		"refuses %s as a user operation",
		(operation) => {
			expect(() => userOperationCost(operation)).toThrow(
				UserOperationRequestError,
			);
		},
	);
});

describe("checkUserOperationBounds", () => {
	const chain = { maxFeePerGas: 20n * GWEI, blockGasLimit: 30_000_000n };
	const operation = (fields: Record<string, unknown> = {}) =>
		userOperationCost({
			callGasLimit: 100_000n,
			verificationGasLimit: 900_000n,
			preVerificationGas: 50_000n,
			maxFeePerGas: 20n * GWEI,
			...fields,
		});

	it("passes an operation priced at the wallet's own estimate", () => {
		expect(() => checkUserOperationBounds(operation(), chain)).not.toThrow();
	});

	it("passes a fee of exactly the multiple, and refuses one wei more", () => {
		const ceiling = chain.maxFeePerGas * USER_OPERATION_FEE_MULTIPLE;
		expect(() =>
			checkUserOperationBounds(operation({ maxFeePerGas: ceiling }), chain),
		).not.toThrow();
		expect(() =>
			checkUserOperationBounds(
				operation({ maxFeePerGas: ceiling + 1n }),
				chain,
			),
		).toThrow(/maxFeePerGas/);
	});

	it("never refuses a fee up to the floor, whatever the estimate", () => {
		const quiet = { maxFeePerGas: 7n, blockGasLimit: 30_000_000n };
		expect(() =>
			checkUserOperationBounds(
				operation({ maxFeePerGas: USER_OPERATION_FEE_FLOOR_WEI }),
				quiet,
			),
		).not.toThrow();
		expect(() =>
			checkUserOperationBounds(
				operation({ maxFeePerGas: USER_OPERATION_FEE_FLOOR_WEI + 1n }),
				quiet,
			),
		).toThrow(UserOperationRequestError);
	});

	it("refuses gas limits that add up to more than the blocks allowed", () => {
		const ceiling = chain.blockGasLimit * USER_OPERATION_GAS_BLOCKS;
		expect(() =>
			checkUserOperationBounds(
				operation({ preVerificationGas: ceiling - 1_000_000n }),
				chain,
			),
		).not.toThrow();
		let thrown: unknown;
		try {
			checkUserOperationBounds(
				operation({ preVerificationGas: ceiling - 1_000_000n + 1n }),
				chain,
			);
		} catch (error) {
			thrown = error;
		}
		expect(thrown).toMatchObject({
			code: -32602,
			message: expect.stringContaining("gas limits"),
		});
	});

	it("does not bound an operation a paymaster pays for, or one that costs nothing", () => {
		expect(() =>
			checkUserOperationBounds(
				operation({
					paymaster: "0x5555555555555555555555555555555555555555",
					maxFeePerGas: 1_000_000n * GWEI,
				}),
				chain,
			),
		).not.toThrow();
		expect(() =>
			checkUserOperationBounds(
				userOperationCost({ maxFeePerGas: 1_000_000n * GWEI }),
				chain,
			),
		).not.toThrow();
	});
});
