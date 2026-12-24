/**
 * Chain family encoded into the WebAuthn user id (1 byte). EVM covers every chain Giano
 * currently deploys to; the byte exists so a future non-EVM family can be distinguished
 * without changing the id layout.
 */
export enum ChainType {
	EVM = 0,
}

export const isChainType = (x: unknown): x is ChainType => {
	return typeof x === "number" && Object.values(ChainType).includes(x);
};
