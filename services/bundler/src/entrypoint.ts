import { type Address, encodeFunctionData, type Hex } from "viem";
import { entryPoint09Abi } from "viem/account-abstraction";
import { packUserOp, type UserOp } from "./userop.js";

/**
 * What the bundler knows about EntryPoint v0.9 itself: how its one call is encoded, the event that
 * says an operation ran, and the gas its inner call needs.
 */

/** `UserOperationEvent`'s topic: the log that says an operation was executed. */
export const USER_OPERATION_EVENT: Hex =
	"0x49628fd1471006c1482da88028e9ce4dbb080b815c9b0344d39e5a8e6ec1419f";

/** `innerHandleOp` refuses to start unless 63/64 of what is left covers the execution limits plus this. */
export const INNER_GAS_OVERHEAD = 10_000n;

/** `handleOps([op], beneficiary)`: one operation per transaction. */
export const handleOpsData = (op: UserOp, beneficiary: Address): Hex =>
	encodeFunctionData({
		abi: entryPoint09Abi,
		functionName: "handleOps",
		args: [[packUserOp(op)], beneficiary],
	});

/**
 * The gas that must be left at the inner call for EntryPoint v0.9 to start it: the execution limits
 * and {@link INNER_GAS_OVERHEAD}, grossed up by 64/63 (EIP-150 keeps 1/64 back).
 */
export const innerCallGas = (
	op: Pick<UserOp, "callGasLimit" | "paymasterPostOpGasLimit">,
): bigint =>
	((op.callGasLimit + (op.paymasterPostOpGasLimit ?? 0n) + INNER_GAS_OVERHEAD) *
		64n) /
	63n;

/**
 * The least gas a handleOps transaction for `op` needs. EntryPoint v0.9 aborts the whole transaction
 * (AA95) unless 63/64 of the gas left at the inner call covers the execution limits, so a gas
 * estimate is floored at this.
 */
export const handleOpsGasFloor = (
	op: Pick<
		UserOp,
		| "callGasLimit"
		| "paymasterPostOpGasLimit"
		| "verificationGasLimit"
		| "paymasterVerificationGasLimit"
		| "preVerificationGas"
	>,
): bigint =>
	innerCallGas(op) +
	op.verificationGasLimit +
	(op.paymasterVerificationGasLimit ?? 0n) +
	op.preVerificationGas;
