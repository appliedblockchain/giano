import { type Address, isAddress } from "viem";
import { GianoError, type GianoErrorOptions } from "./giano-error";

/** JSON-RPC "invalid params": the operation is malformed, or its fee is out of bounds. */
const INVALID_PARAMS = -32602;
/** JSON-RPC "internal error": the chain could not be read, so the fee could not be checked. */
const INTERNAL_ERROR = -32603;

/**
 * An `eth_signUserOperation` request the wallet refuses before it shows or signs anything: `code`
 * is the JSON-RPC code the application gets (-32602 for a malformed or out-of-bounds operation,
 * -32603 when the chain could not be read to check it).
 */
export class UserOperationRequestError extends GianoError {
	constructor(
		public readonly code: number,
		message: string,
		options?: GianoErrorOptions,
	) {
		super(message, options);
	}
}

/**
 * What signing a user operation can cost, read from the fields the signature covers.
 *
 * The account signs the EntryPoint v0.7 hash of the unpacked fields (`callGasLimit`,
 * `verificationGasLimit`, `preVerificationGas`, `maxFeePerGas`, `maxPriorityFeePerGas`, `paymaster`
 * and its two gas limits, `factory`). A field that is absent is signed as zero, and the paymaster's
 * gas limits are signed only with a `paymaster`, so they count here only then. Packed fields
 * (`accountGasLimits`, `gasFees`, `paymasterAndData`, `initCode`) are not what is signed and are
 * not read.
 */
export type UserOperationCost = {
	callGasLimit: bigint;
	verificationGasLimit: bigint;
	preVerificationGas: bigint;
	/** Zero without a paymaster. */
	paymasterVerificationGasLimit: bigint;
	/** Zero without a paymaster. */
	paymasterPostOpGasLimit: bigint;
	maxFeePerGas: bigint;
	maxPriorityFeePerGas: bigint;
	/** The sum of the five gas fields: the gas the EntryPoint can charge for. */
	gasLimit: bigint;
	/** `gasLimit × maxFeePerGas`: the most the payer can be charged, in wei. */
	maxCostWei: bigint;
	/** Who is charged: the account itself (its balance and EntryPoint deposit), or a paymaster. */
	payer: "account" | "paymaster";
	paymaster?: Address;
	/** Set when the operation deploys the account through this factory. */
	factory?: Address;
};

/**
 * How many times the wallet's own current fee estimate an account-paid operation's `maxFeePerGas`
 * may be. The honest raw flow signs an operation the wallet priced itself, at most a few minutes
 * earlier (a sponsorship reservation lasts 300 s). Over such a span a base fee can fall by a few
 * times at the very most (12.5% a block on Ethereum, less on an OP-stack chain), and an
 * application that prices an operation itself adds a margin of 1.5 to 3 times. Ten leaves room for
 * both together, and still refuses a fee set to move the account's balance to whoever bundles the
 * operation.
 */
export const USER_OPERATION_FEE_MULTIPLE = 10n;

/**
 * A `maxFeePerGas` up to this (1 gwei) is never refused for being above the estimate: on a devnet,
 * or a chain whose fees are a few wei, ten times the estimate is still next to nothing, and an
 * application's fixed fee would be refused for no gain.
 */
export const USER_OPERATION_FEE_FLOOR_WEI = 1_000_000_000n;

/**
 * How many block gas limits the gas fields of an account-paid operation may add up to. The
 * execution limits (call, verification) cannot exceed one block, or the operation could never be
 * included. The other block is left for `preVerificationGas`, which is charged without being run,
 * and on an OP-stack chain carries the L1 data fee as L2 gas: no fixed figure fits every chain, so
 * the ceiling follows the chain's own block.
 */
export const USER_OPERATION_GAS_BLOCKS = 2n;

const UINT128_MAX = (1n << 128n) - 1n;
const UINT256_MAX = (1n << 256n) - 1n;

const invalid = (message: string): UserOperationRequestError =>
	new UserOperationRequestError(
		INVALID_PARAMS,
		`eth_signUserOperation: ${message}`,
	);

/**
 * A gas or fee field as the signer reads it: absent is zero; otherwise a bigint, a non-negative
 * safe integer, or a hex or decimal string of one. Anything else is refused.
 */
function quantity(
	operation: Record<string, unknown>,
	field: string,
	max: bigint,
): bigint {
	const value = operation[field];
	if (value === undefined || value === null) return 0n;
	let parsed: bigint;
	if (typeof value === "bigint") parsed = value;
	else if (typeof value === "number" && Number.isSafeInteger(value))
		parsed = BigInt(value);
	else if (typeof value === "string" && /^(0x[0-9a-fA-F]+|[0-9]+)$/.test(value))
		parsed = BigInt(value);
	else throw invalid(`\`${field}\` is not a quantity`);
	if (parsed < 0n) throw invalid(`\`${field}\` is negative`);
	if (parsed > max) throw invalid(`\`${field}\` is too large`);
	return parsed;
}

/** An optional address field: absent (or empty, which the signer treats as absent), or an address. */
function optionalAddress(
	operation: Record<string, unknown>,
	field: string,
): Address | undefined {
	const value = operation[field];
	if (value === undefined || value === null || value === "") return undefined;
	if (typeof value !== "string" || !isAddress(value, { strict: false }))
		throw invalid(`\`${field}\` is not an address`);
	return value;
}

/**
 * The cost of a user operation to sign (see {@link UserOperationCost}). Throws a
 * {@link UserOperationRequestError} (-32602) when the operation is not an object, or a gas, fee,
 * `paymaster` or `factory` field is malformed.
 */
export function userOperationCost(operation: unknown): UserOperationCost {
	if (
		typeof operation !== "object" ||
		operation === null ||
		Array.isArray(operation)
	)
		throw invalid("the user operation must be an object");
	const fields = operation as Record<string, unknown>;
	const paymaster = optionalAddress(fields, "paymaster");
	const factory = optionalAddress(fields, "factory");
	const callGasLimit = quantity(fields, "callGasLimit", UINT128_MAX);
	const verificationGasLimit = quantity(
		fields,
		"verificationGasLimit",
		UINT128_MAX,
	);
	const preVerificationGas = quantity(
		fields,
		"preVerificationGas",
		UINT256_MAX,
	);
	const maxFeePerGas = quantity(fields, "maxFeePerGas", UINT128_MAX);
	const maxPriorityFeePerGas = quantity(
		fields,
		"maxPriorityFeePerGas",
		UINT128_MAX,
	);
	// Validated either way, so a malformed value never reaches the signer; counted only when signed.
	const paymasterVerification = quantity(
		fields,
		"paymasterVerificationGasLimit",
		UINT128_MAX,
	);
	const paymasterPostOp = quantity(
		fields,
		"paymasterPostOpGasLimit",
		UINT128_MAX,
	);
	const paymasterVerificationGasLimit = paymaster ? paymasterVerification : 0n;
	const paymasterPostOpGasLimit = paymaster ? paymasterPostOp : 0n;
	const gasLimit =
		callGasLimit +
		verificationGasLimit +
		preVerificationGas +
		paymasterVerificationGasLimit +
		paymasterPostOpGasLimit;
	return {
		callGasLimit,
		verificationGasLimit,
		preVerificationGas,
		paymasterVerificationGasLimit,
		paymasterPostOpGasLimit,
		maxFeePerGas,
		maxPriorityFeePerGas,
		gasLimit,
		maxCostWei: gasLimit * maxFeePerGas,
		payer: paymaster ? "paymaster" : "account",
		...(paymaster ? { paymaster } : {}),
		...(factory ? { factory } : {}),
	};
}

/**
 * True when the chain must be read to check the operation (see {@link checkUserOperationBounds}):
 * the account pays, and the operation can cost something. A paymaster's funds are its own to
 * protect, and an operation that can cost nothing needs no bound.
 */
export function needsUserOperationBounds(cost: UserOperationCost): boolean {
	return cost.payer === "account" && cost.maxCostWei > 0n;
}

/**
 * Refuses (-32602) an account-paid operation whose fee is not a network fee: a `maxFeePerGas` more
 * than {@link USER_OPERATION_FEE_MULTIPLE} times the wallet's own current estimate (and above
 * {@link USER_OPERATION_FEE_FLOOR_WEI}), or gas fields that add up to more than
 * {@link USER_OPERATION_GAS_BLOCKS} blocks. Whoever bundles an operation is paid its fee, so an
 * application that got such an operation signed could bundle it itself and take the account's
 * balance. `maxPriorityFeePerGas` needs no bound of its own: the EntryPoint never charges more
 * than `maxFeePerGas` a gas.
 */
export function checkUserOperationBounds(
	cost: UserOperationCost,
	chain: {
		/** The wallet's own current `maxFeePerGas` estimate for the chain. */
		maxFeePerGas: bigint;
		/** The gas limit of the chain's latest block. */
		blockGasLimit: bigint;
	},
): void {
	if (!needsUserOperationBounds(cost)) return;
	const estimated = chain.maxFeePerGas * USER_OPERATION_FEE_MULTIPLE;
	const feeCeiling =
		estimated > USER_OPERATION_FEE_FLOOR_WEI
			? estimated
			: USER_OPERATION_FEE_FLOOR_WEI;
	if (cost.maxFeePerGas > feeCeiling) {
		throw invalid(
			`\`maxFeePerGas\` (${cost.maxFeePerGas} wei) is more than ${USER_OPERATION_FEE_MULTIPLE} times the current network fee (${chain.maxFeePerGas} wei), and the account pays it; prepare the operation again`,
		);
	}
	const gasCeiling = chain.blockGasLimit * USER_OPERATION_GAS_BLOCKS;
	if (cost.gasLimit > gasCeiling) {
		throw invalid(
			`the gas limits add up to ${cost.gasLimit}, more than ${USER_OPERATION_GAS_BLOCKS} blocks of this chain (${chain.blockGasLimit} gas each), and the account pays for them`,
		);
	}
}

/** The -32603 for an account-paid operation whose bounds could not be checked. Never skipped. */
export function userOperationBoundsUnavailable(
	cause?: unknown,
): UserOperationRequestError {
	return new UserOperationRequestError(
		INTERNAL_ERROR,
		"eth_signUserOperation: the network fee of this user operation could not be checked against the chain, so it was not signed; try again",
		{ cause },
	);
}
