import { Eip1559FeesNotSupportedError, type PublicClient } from "viem";
import type { ChainAccessors } from "./state";
import type { CreateGianoProviderParams } from "./types";

export type FeeValues = { maxFeePerGas: bigint; maxPriorityFeePerGas: bigint };

/** Fee precedence: explicit request > bundler-prepared > fallback estimation. */
export function resolveUserOpFees(
	requested: Partial<FeeValues>,
	prepared: Partial<FeeValues>,
	fallback: FeeValues,
): FeeValues {
	return {
		maxFeePerGas:
			requested.maxFeePerGas ?? prepared.maxFeePerGas ?? fallback.maxFeePerGas,
		maxPriorityFeePerGas:
			requested.maxPriorityFeePerGas ??
			prepared.maxPriorityFeePerGas ??
			fallback.maxPriorityFeePerGas,
	};
}

/** Resolves the fees of one request: see {@link createFeesFor}. */
export type FeesFor = (requested: Partial<FeeValues>) => Promise<FeeValues>;

/**
 * Builds the provider's fee resolver from the integrator's `estimateFeesPerGas`, or from the
 * current chain's own estimate when there is none.
 */
export function createFeesFor(
	options: Pick<CreateGianoProviderParams, "estimateFeesPerGas">,
	{
		requireChain,
		requireClient,
	}: Pick<ChainAccessors, "requireChain" | "requireClient">,
): FeesFor {
	// The default reads fees from the current chain. A fixed figure cannot serve every chain: 200
	// gwei is three orders of magnitude above an L2's fees, so it trips the relay's per-chain fee
	// caps and inflates the paymaster prefund ("AA31 paymaster deposit too low").
	const estimateFeesPerGas =
		options.estimateFeesPerGas ??
		(async (_chainId: number) => {
			const readClient: PublicClient = requireClient();
			try {
				const { maxFeePerGas, maxPriorityFeePerGas } =
					await readClient.estimateFeesPerGas();
				return { maxFeePerGas, maxPriorityFeePerGas };
			} catch (error) {
				// Only a chain without EIP-1559 fees falls back. Any other failure (a rate-limited or
				// failed block read) is rethrown: on an EIP-1559 chain the legacy price as the
				// priority fee would trip the relay's max-priority-fee cap, where a retry would pass.
				if (!(error instanceof Eip1559FeesNotSupportedError)) throw error;
				// A chain without EIP-1559 fees: both fields are the legacy gas price. The bundler sends
				// a legacy transaction at maxFeePerGas, and the EntryPoint pays back maxFeePerGas only
				// when the two are equal (otherwise min(maxFee, basefee + priority), about the gas
				// price): a larger maxFee would cost the bundler the difference, and double the prefund.
				const gasPrice = await readClient.getGasPrice();
				return { maxFeePerGas: gasPrice, maxPriorityFeePerGas: gasPrice };
			}
		});

	// The request's fees, estimated only when one is missing: a request that prices itself must
	// not fail because the chain's fee estimate could not be read. An explicit 0 is a value.
	const feesFor = async (requested: Partial<FeeValues>): Promise<FeeValues> =>
		requested.maxFeePerGas != null && requested.maxPriorityFeePerGas != null
			? {
					maxFeePerGas: requested.maxFeePerGas,
					maxPriorityFeePerGas: requested.maxPriorityFeePerGas,
				}
			: resolveUserOpFees(
					requested,
					{},
					await estimateFeesPerGas(requireChain().id),
				);

	return feesFor;
}
