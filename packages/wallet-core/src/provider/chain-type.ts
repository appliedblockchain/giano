/**
 * Chain family encoded into the WebAuthn user id (1 byte). EVM covers every chain Giano
 * currently deploys to; the byte exists so a future non-EVM family can be distinguished
 * without changing the id layout. `HARDHAT` is kept as a deprecated alias of the EVM
 * value so existing encoded ids keep decoding.
 */
export enum ChainType {
	EVM = 0,
	/** @deprecated use EVM — retained as a 0-valued alias for backward compatibility */
	// biome-ignore lint/suspicious/noDuplicateEnumValues: deprecated alias of EVM, kept so existing encoded ids decode
	HARDHAT = 0,
}

export const isChainType = (x: unknown): x is ChainType => {
	return typeof x === "number" && Object.values(ChainType).includes(x);
};
