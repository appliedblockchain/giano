import { GianoError } from "../giano-error";
import type { CreateGianoProviderParams, GianoProviderChain } from "./types";

const FIELDS = ["transport", "bundler", "factoryAddress"] as const;

/** Whether this chain's bundler client estimates fees itself (viem's `userOperation` option). */
export function bundlerEstimatesFees(
	bundler: GianoProviderChain["bundler"],
): boolean {
	return typeof bundler.userOperation?.estimateFeesPerGas === "function";
}

/**
 * Checks the chain configuration of a provider and returns it by chain id. Every mistake fails
 * here, when the provider is created, with the chain id and the field in the message, and not at
 * the first request that happens to need the missing part.
 */
export function validateProviderChains({
	chains,
	initialChainId,
	estimateFeesPerGas,
}: Pick<
	CreateGianoProviderParams,
	"chains" | "initialChainId" | "estimateFeesPerGas"
>): ReadonlyMap<number, GianoProviderChain> {
	if (!Array.isArray(chains) || chains.length === 0) {
		throw new GianoError(
			"createGianoProvider: `chains` must list at least one chain, each as { chain, transport, bundler, factoryAddress }",
		);
	}
	const byId = new Map<number, GianoProviderChain>();
	chains.forEach((entry: GianoProviderChain | undefined, index: number) => {
		const id = entry?.chain?.id;
		if (typeof id !== "number") {
			throw new GianoError(
				`createGianoProvider: chains[${index}] has no \`chain\` (a viem chain with its id)`,
			);
		}
		if (byId.has(id)) {
			throw new GianoError(
				`createGianoProvider: chain ${id} is listed twice in \`chains\``,
			);
		}
		const chain = entry as GianoProviderChain;
		for (const field of FIELDS) {
			if (!chain[field]) {
				throw new GianoError(
					`createGianoProvider: chain ${id} has no \`${field}\``,
				);
			}
		}
		// WK-04: fees must be known before the paymaster hooks run, so they must come from somewhere.
		if (!estimateFeesPerGas && !bundlerEstimatesFees(chain.bundler)) {
			throw new GianoError(
				`createGianoProvider: chain ${id} has no fee estimation: give \`estimateFeesPerGas\`, or a \`bundler\` created with \`userOperation.estimateFeesPerGas\``,
			);
		}
		byId.set(id, chain);
	});
	if (!byId.has(initialChainId)) {
		throw new GianoError(
			`createGianoProvider: \`initialChainId\` ${initialChainId} is not in \`chains\` (${[...byId.keys()].join(", ")})`,
		);
	}
	return byId;
}
