import type {
	Account,
	Address,
	Chain,
	PublicClient,
	Transport,
	WalletClient,
} from "viem";

/**
 * A viem public client. Reads only — every read path on this SDK needs one and nothing else.
 */
export type PaymasterPublicClient = PublicClient<Transport, Chain | undefined>;

/**
 * A viem wallet client. This is the signer seam, and the only one.
 *
 * The SDK never accepts a private key, a mnemonic or a keystore, and never constructs an account.
 * The caller builds a wallet client from whatever custody it actually uses — a browser extension
 * over EIP-1193, a hardware wallet, a KMS transport, a local account in a script — and hands it
 * over already able to sign. That keeps key material outside this package entirely, which is what
 * makes the same code safe to run in an admin browser tab and in an operations script.
 */
export type PaymasterWalletClient = WalletClient<
	Transport,
	Chain | undefined,
	Account | undefined
>;

export type PaymasterClientConfig = {
	/** The paymaster proxy address. Stable across upgrades; this is what tenants fund. */
	address: Address;
	publicClient: PaymasterPublicClient;
	/** Omit for a read-only client. Every write throws {@link SignerRequiredError} without it. */
	walletClient?: PaymasterWalletClient;
	/**
	 * Blocks one log read covers, ending at the head unless the caller names a range.
	 *
	 * Log-backed reads are a *window*, never the whole history — see {@link getSponsorships}. The
	 * default is a little under the 10,000 that the common public endpoints allow; a node with a
	 * tighter cap narrows this on its own at the first refusal, so this is worth setting only to
	 * skip that one discovery round trip.
	 */
	logWindow?: bigint;
	/**
	 * The block that deployed the proxy. On an RPC that refuses `eth_getStorageAt`, the search
	 * through the proxy's `Upgraded` logs starts here instead of at block 0. {@link
	 * GianoPaymasterClient.fromRegistry} sets it from the contracts registry.
	 */
	deployBlock?: bigint;
	/**
	 * Sends writes with this gas limit, without simulating them. For Silent Data, whose RPC replaces
	 * `from` on unsigned calls, so a role-gated simulation always fails.
	 */
	writeGasLimit?: bigint;
};

/**
 * How a caller asks for slugs alongside the roster.
 *
 * Convenience only. A caller that needs to know *which blocks* the labels came from — to say so on
 * screen, or to page back for the ones that predate them — should call {@link
 * GianoPaymasterClient.getTenantSlugs} itself and merge, since that returns the window and this
 * cannot.
 */
export type TenantListOptions = {
	withSlugs?: boolean;
};
