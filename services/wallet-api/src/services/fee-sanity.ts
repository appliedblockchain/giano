import type { Hex } from "viem";
import type { LiveFees } from "./chain-fees.js";

/**
 * The bounds sponsorship holds an operation's fees and preVerificationGas to, next to what the
 * chain charges now.
 *
 * Why they exist. A sponsored operation need not pass through Giano's bundler: anyone may hand it
 * to the EntryPoint and name themselves beneficiary. The EntryPoint pays the beneficiary
 * `gas × min(maxFeePerGas, baseFee + maxPriorityFeePerGas)` from the paymaster's deposit, and pays
 * preVerificationGas in full. The base fee is burned; everything above it is the beneficiary's. The
 * relay's static caps (chain-fee-caps.ts) sit far above normal fees on purpose, so with them alone a
 * session holder could have a priority fee at the cap signed and collect nearly the tenant's whole
 * per-operation cap. These bounds follow the chain's live fees instead.
 *
 * What they leave. A self-bundler is still paid for gas at a sane price, with the margin below on
 * top. Closing that takes a control in the paymaster contract (a beneficiary or bundler
 * restriction), not in this service.
 */

export type FeeSanityOptions = {
	/**
	 * How far above the chain's live fees an operation's may be, in percent (500 = five times).
	 *
	 * The published wallets price an operation as viem does: `maxFeePerGas = 1.2 × baseFee + tip`,
	 * `maxPriorityFeePerGas = tip`, the tip from `eth_maxPriorityFeePerGas`, read through
	 * wallet-api's own relay just before `pm_getPaymasterData` (no user step in between). So an
	 * honest operation differs from this service's reading only by time: this reading is cached for
	 * 5 seconds, and a base fee falls at most 12.5% a block on Ethereum. At 500, the wallet's
	 * `1.2 × baseFee` still passes after the base fee has fallen to a quarter of what the wallet saw
	 * (ten consecutive empty blocks), and a tip passes at five times the suggestion read here.
	 */
	marginPercent: bigint;
	/**
	 * A priority fee up to this passes whatever the node suggests, in wei. Suggestions on a chain
	 * with a near-zero tip move between 0 and a few thousand wei from one read to the next, and a
	 * margin on 0 is 0. Not applied on a chain whose node reports no charge at all (see
	 * `feeSanityFailures`).
	 */
	minPriorityFeeCapWei: bigint;
};

const scale = (value: bigint, percent: bigint) => (value * percent) / 100n;
const max = (a: bigint, b: bigint) => (a > b ? a : b);

/**
 * The fee bounds the operation exceeds; empty when it is within them.
 *
 * EIP-1559 chain, with `tipBound = max(margin × suggested tip, floor)`:
 *
 * - `maxFeePerGas ≤ margin × baseFee + tipBound`, always.
 * - `maxPriorityFeePerGas ≤ tipBound`, or `maxFeePerGas ≤ baseFee + tipBound`. The second form is
 *   a wallet that put the gas price in both fields (wallet-kit does when a fee read fails). What
 *   the beneficiary keeps is the price above the base fee, and with `maxFeePerGas` that close to
 *   the base fee it is within `tipBound` whatever the priority field says. It grows only if the
 *   base fee falls before inclusion, by that fall.
 *
 * A chain whose node reports a base fee of 0 and a suggested tip of 0 charges nothing: every wei of
 * a non-zero fee would be the beneficiary's, so none is signed and the floor does not apply.
 *
 * Legacy chain (no base fee): both fields `≤ margin × gasPrice`.
 *
 * A `maxFeePerGas` of 0 offers nothing to bound; the route decides whether the chain accepts it.
 */
export function feeSanityFailures(
	fees: { maxFeePerGas: bigint; maxPriorityFeePerGas: bigint },
	live: LiveFees,
	options: FeeSanityOptions,
): string[] {
	const { maxFeePerGas, maxPriorityFeePerGas } = fees;
	if (maxFeePerGas === 0n) return [];
	const { marginPercent } = options;
	const failures: string[] = [];

	if (live.kind === "legacy") {
		const bound = scale(live.gasPrice, marginPercent);
		for (const [field, value] of [
			["maxFeePerGas", maxFeePerGas],
			["maxPriorityFeePerGas", maxPriorityFeePerGas],
		] as const)
			if (value > bound)
				failures.push(
					`${field} ${value} > ${bound}, ${marginPercent}% of the chain's gas price ${live.gasPrice}`,
				);
		return failures;
	}

	const { baseFeePerGas, priorityFeePerGas } = live;
	const chargesGas = baseFeePerGas > 0n || priorityFeePerGas > 0n;
	const tipBound = chargesGas
		? max(scale(priorityFeePerGas, marginPercent), options.minPriorityFeeCapWei)
		: 0n;
	const feeBound = scale(baseFeePerGas, marginPercent) + tipBound;
	if (maxFeePerGas > feeBound)
		failures.push(
			`maxFeePerGas ${maxFeePerGas} > ${feeBound}, ${marginPercent}% of the chain's base fee ${baseFeePerGas} plus the priority fee bound ${tipBound}`,
		);
	if (
		maxPriorityFeePerGas > tipBound &&
		maxFeePerGas > baseFeePerGas + tipBound
	)
		failures.push(
			`maxPriorityFeePerGas ${maxPriorityFeePerGas} > ${tipBound}, the bound from the chain's suggested priority fee ${priorityFeePerGas}`,
		);
	return failures;
}

/** `paymasterAndData` as this service issues it: 52 bytes of prefix, 65 of header fields, a 65-byte signature. */
export const PAYMASTER_AND_DATA_BYTES = 182;
/**
 * The longest account signature the bound leaves room for. The operation is not signed yet when
 * sponsorship is asked for, and its signature is not part of what the authorisation covers, so a
 * length the client sends cannot be used. Giano's WebAuthn stub is 608 bytes; a real one is of that
 * order (authenticator data, the client data JSON, r and s).
 */
export const SIGNATURE_BYTES_BOUND = 2048;

const OVERHEAD = {
	fixed: 21_000n,
	perUserOp: 18_300n,
	perWord: 4n,
	perByte: 16n,
};
const bytesOf = (hex: Hex | undefined) => (hex ? (hex.length - 2) / 2 : 0);
const word = (bytes: number) => Math.ceil(bytes / 32) * 32;

/**
 * An upper bound on the preVerificationGas of an operation on a chain with no L1 data fee, before
 * any margin: the ERC-4337 reference formula giano-bundler (services/bundler/src/pvg.ts), Alto and
 * the eth-infinitism bundler use, with every assumption taken upwards. The transaction base and the
 * per-operation overhead, plus calldata gas for the ABI-encoded packed operation with every byte
 * counted as non-zero. The signature and paymasterAndData are counted at twice their length plus
 * two, which is how giano-bundler's estimate sizes them.
 *
 * giano-bundler's own figure is at most this one for any signature up to `SIGNATURE_BYTES_BOUND`,
 * and it answers 110% of its figure: so the margin applied to this bound is never below 110%
 * (config.ts), and the default 200% leaves a bundler with other overheads most of twice it. Only
 * the signed, variable parts are inputs: the calldata and the factory data.
 */
export function staticPreVerificationGasBound(op: {
	callData: Hex;
	factoryData?: Hex;
	hasFactory: boolean;
}): bigint {
	const initCode = op.hasFactory ? 20 + bytesOf(op.factoryData) : 0;
	// Nine head words, then each dynamic field: a length word and the padded bytes.
	const encoded =
		9 * 32 +
		[
			initCode,
			bytesOf(op.callData),
			2 * PAYMASTER_AND_DATA_BYTES + 2,
			2 * SIGNATURE_BYTES_BOUND + 2,
		].reduce((sum, bytes) => sum + 32 + word(bytes), 0);
	return (
		OVERHEAD.fixed +
		OVERHEAD.perUserOp +
		OVERHEAD.perByte * BigInt(encoded) +
		OVERHEAD.perWord * BigInt(encoded / 32)
	);
}

/** The preVerificationGas bound the operation exceeds, as a refusal detail; undefined when within it. */
export function preVerificationGasFailure(
	op: Parameters<typeof staticPreVerificationGasBound>[0] & {
		preVerificationGas: bigint;
	},
	marginPercent: bigint,
): string | undefined {
	const bound = scale(staticPreVerificationGasBound(op), marginPercent);
	return op.preVerificationGas > bound
		? `preVerificationGas ${op.preVerificationGas} > ${bound}, ${marginPercent}% of what an operation of this size needs on a chain with no L1 data fee`
		: undefined;
}
