/** A chain id in the hex form EIP-1193 uses (`0x1` for 1). */
export const toHexChainId = (chainId: number): string =>
	`0x${chainId.toString(16)}`;

/** A JSON-RPC quantity, whether the bundler wrote it as hex or as a number. */
export const quantity = (value: unknown): string =>
	typeof value === "number" || typeof value === "bigint"
		? `0x${value.toString(16)}`
		: String(value);
