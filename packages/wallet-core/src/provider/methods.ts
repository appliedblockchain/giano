/**
 * What the provider does with a method name before it runs anything.
 *
 * wallet-core cannot depend on wallet-transport, so the two lists below repeat
 * `WALLET_METHOD_ALIASES` and `WALLET_CHAIN_READ_METHODS` of that package. wallet-kit, which
 * depends on both, has the test that keeps them equal (`test/wallet-methods.test.ts`).
 */

/**
 * The names Giano's custom methods had before they moved to the `giano_` namespace, each with the
 * name it has now. The provider accepts the former names for this major release.
 */
export const PROVIDER_METHOD_ALIASES: Readonly<Record<string, string>> = {
	signed_eth_call: "giano_signedCall",
	eth_prepareUserOperation: "giano_prepareUserOperation",
	eth_signUserOperation: "giano_signUserOperation",
	eth_sendSignedUserOperation: "giano_sendSignedUserOperation",
	waitForUserOperationReceipt: "giano_waitForUserOperationReceipt",
};

/** The name the provider knows `method` by: a former name's `giano_*` name, else `method`. */
export function canonicalProviderMethod(method: string): string {
	return Object.hasOwn(PROVIDER_METHOD_ALIASES, method)
		? PROVIDER_METHOD_ALIASES[method]
		: method;
}

/**
 * The read-only methods of the chain's node that the provider forwards to it as they come. Every
 * other method the provider does not answer itself is refused with 4200 and never reaches the
 * node: a name the provider does not know must not skip its checks by being passed on.
 */
export const PROVIDER_CHAIN_READ_METHODS: ReadonlySet<string> = new Set([
	"eth_call",
	"eth_getCode",
	"eth_getBalance",
	"eth_getStorageAt",
	"eth_getTransactionCount",
	"eth_estimateGas",
	"eth_gasPrice",
	"eth_maxPriorityFeePerGas",
	"eth_feeHistory",
	"eth_blockNumber",
	"eth_getBlockByNumber",
	"eth_getBlockByHash",
	"eth_getTransactionByHash",
	"eth_getTransactionReceipt",
	"eth_getLogs",
	"net_version",
]);
