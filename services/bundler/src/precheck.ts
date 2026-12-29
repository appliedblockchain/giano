import { chargesNoGas } from "@appliedblockchain/giano-contracts";
import type { Address, PublicClient } from "viem";
import type { ChainType } from "./config.js";
import { ERROR_CODES, RpcError } from "./errors.js";
import { l1FeeGas, scale, staticPreVerificationGas } from "./pvg.js";
import type { UserOp } from "./userop.js";

/**
 * Checks that need no simulation, in the order Alto made them. Each rule is a function of the
 * operation and of what was read from the chain; {@link createPrecheck} makes the reads, in the
 * order the rules need them, so an operation refused early costs no further node call.
 */

/**
 * The share of the L1 data fee, measured at submission, that preVerificationGas must cover. The
 * estimator adds 25% to the same figure (estimator.ts), so an estimated operation still passes
 * after the L1 fee rises, or the L2 price falls, by up to 1.25 / 0.8 = 1.56×.
 */
export const L1_FEE_REQUIRED_PERCENT = 80n;

/** The gas limits an operation cannot do without. */
export function checkGasLimits(
	op: Pick<UserOp, "verificationGasLimit" | "preVerificationGas">,
): void {
	if (op.verificationGasLimit < 10_000n)
		throw new RpcError(
			ERROR_CODES.invalidParams,
			"verificationGasLimit must be at least 10000",
		);
	if (op.preVerificationGas === 0n)
		throw new RpcError(
			ERROR_CODES.invalidParams,
			"user operation gas limits must be larger than 0",
		);
}

/** preVerificationGas covers `required`: the gas the EntryPoint does not meter. */
export function checkPreVerificationGas(
	op: Pick<UserOp, "preVerificationGas">,
	required: bigint,
): void {
	if (op.preVerificationGas < required) {
		throw new RpcError(
			ERROR_CODES.validationReverted,
			`preVerificationGas is not enough, required: ${required}, got: ${op.preVerificationGas}`,
		);
	}
}

/**
 * The operation's fees against the latest block's base fee (`null` or `undefined` on a chain
 * without one). Sent at the operation's own fees, so an operation priced below the base fee cannot
 * be included.
 */
export function checkFeesAgainstBaseFee(
	op: Pick<UserOp, "maxFeePerGas" | "maxPriorityFeePerGas">,
	baseFeePerGas: bigint | null | undefined,
): void {
	// A legacy transaction pays maxFeePerGas per gas, while the EntryPoint reimburses at most
	// maxPriorityFeePerGas + basefee: anything lower leaves the executor paying the difference.
	if (baseFeePerGas == null && op.maxPriorityFeePerGas < op.maxFeePerGas) {
		throw new RpcError(
			ERROR_CODES.invalidParams,
			`maxPriorityFeePerGas must equal maxFeePerGas on a chain without a base fee (current maxFeePerGas: ${op.maxFeePerGas}, maxPriorityFeePerGas: ${op.maxPriorityFeePerGas})`,
		);
	}
	if (baseFeePerGas != null && op.maxFeePerGas < baseFeePerGas) {
		throw new RpcError(
			ERROR_CODES.invalidParams,
			`maxFeePerGas must be at least ${baseFeePerGas} (current maxFeePerGas: ${op.maxFeePerGas})`,
		);
	}
}

/**
 * The operation's tip against the market (the gas price on a chain without a base fee, else the
 * node's priority fee): at least `minPriorityFeePercent` of it. A tip far below the market leaves
 * the transaction unmined, and its cancellation is the executor's cost.
 */
export function checkPriorityFee(
	op: Pick<UserOp, "maxFeePerGas" | "maxPriorityFeePerGas">,
	baseFeePerGas: bigint | null | undefined,
	market: bigint,
	minPriorityFeePercent: number,
): void {
	const least = scale(market, BigInt(minPriorityFeePercent));
	if (op.maxPriorityFeePerGas < least) {
		throw new RpcError(
			ERROR_CODES.invalidParams,
			`maxPriorityFeePerGas must be at least ${least}, ${minPriorityFeePercent}% of the chain's current ${baseFeePerGas == null ? "gas price" : "priority fee"} ${market} (current maxPriorityFeePerGas: ${op.maxPriorityFeePerGas})`,
		);
	}
	// The tip a block producer gets is capped by what the max fee leaves above the base fee: a
	// max fee just over the base fee is a near-zero tip, whatever maxPriorityFeePerGas says.
	if (baseFeePerGas != null && op.maxFeePerGas - baseFeePerGas < least) {
		throw new RpcError(
			ERROR_CODES.invalidParams,
			`maxFeePerGas must be at least ${baseFeePerGas + least}, the current base fee ${baseFeePerGas} plus the least priority fee ${least} (current maxFeePerGas: ${op.maxFeePerGas})`,
		);
	}
}

export function createPrecheck(options: {
	client: PublicClient;
	chainId: number;
	/** Whether the chain charges an L1 data fee, which a fee of 0 would leave unpaid. */
	chainType: ChainType;
	entryPoint: Address;
	/** The executor whose handleOps transaction the L1 data fee is measured for, read when needed. */
	beneficiary: () => Address;
	/** See SubmitterOptions.minPriorityFeePercent. 0 turns the check off. */
	minPriorityFeePercent: number;
}): (op: UserOp) => Promise<void> {
	const { client, chainId, entryPoint } = options;
	return async (op: UserOp) => {
		checkGasLimits(op);
		let required = staticPreVerificationGas(op, "exact");
		// The executor pays the L1 data fee of its handleOps transaction too, and is reimbursed for
		// it only through preVerificationGas. The fee is measured now, and the estimate measured it
		// earlier with 25% on top: the L1 fee and the L2 price both move in between (a passkey
		// prompt, say), so a share of today's figure is enough, as in Alto.
		if (options.chainType === "op-stack")
			required += scale(
				await l1FeeGas(client, op, entryPoint, options.beneficiary(), chainId),
				L1_FEE_REQUIRED_PERCENT,
			);
		checkPreVerificationGas(op, required);
		// Sent at the operation's own fees, so an operation priced below the base fee cannot be included.
		const block = await client.getBlock({ blockTag: "latest" });
		checkFeesAgainstBaseFee(op, block.baseFeePerGas);
		// A fee of 0 is right only where gas costs nothing. Elsewhere a legacy-priced transaction at
		// gas price 0 is never mined, and on an OP Stack chain the executor would pay the L1 fee alone.
		if (
			op.maxFeePerGas === 0n &&
			!(await chargesNoGas(client, {
				block,
				opStack: options.chainType === "op-stack",
			}))
		) {
			throw new RpcError(
				ERROR_CODES.invalidParams,
				"maxFeePerGas must be larger than 0 on a chain that charges for gas",
			);
		}
		// A tip far below the market leaves the transaction unmined, and its cancellation is the
		// executor's cost. A fee of 0 got here only on a chain that charges nothing.
		if (op.maxFeePerGas > 0n && options.minPriorityFeePercent > 0) {
			const market =
				block.baseFeePerGas == null
					? await client.getGasPrice()
					: await client.estimateMaxPriorityFeePerGas();
			checkPriorityFee(
				op,
				block.baseFeePerGas,
				market,
				options.minPriorityFeePercent,
			);
		}
	};
}
