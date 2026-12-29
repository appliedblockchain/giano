/**
 * One way to connect to a chain known only by its RPC URL, for every deploy entry point (deploy:cli,
 * the guided wizard, local:deploy, the rehearsal): the chain definition, the transport, signed or
 * not, and the clients built on them.
 */
import {
	type Account,
	type Address,
	type Chain,
	createPublicClient,
	createTestClient,
	createWalletClient,
	defineChain,
	type HttpTransportConfig,
	http,
	type LocalAccount,
	type PublicClient,
	type TestClient,
	type Transport,
	type WalletClient,
} from "viem";
import { LOCAL_CHAIN_IDS } from "./config";
import { signedHttp } from "./signed-rpc";

/** The chain definition viem wants, for a chain reached through `url` alone. */
export function rpcChain(id: number, name: string, url: string): Chain {
	return defineChain({
		id,
		name,
		nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
		rpcUrls: { default: { http: [url] } },
	});
}

export type ChainSession = {
	url: string;
	chainId: number;
	chain: Chain;
	transport: Transport;
	publicClient: PublicClient;
	/** One of the repository's local anvil chains (LOCAL_CHAIN_IDS). */
	local: boolean;
};

export type SessionOptions = {
	/** The chain's name in its definition; `chain-<id>` when not given. */
	name?: (chainId: number) => string;
	/**
	 * Signs every request of the session's transport (deploy/signed-rpc.ts), for an RPC that replaces
	 * `from` on an unsigned eth_call or eth_estimateGas (Silent Data).
	 */
	signer?: LocalAccount;
	/** The transport's own options (timeout, retry count). Each entry point keeps its own. */
	http?: Omit<HttpTransportConfig, "fetchFn">;
};

/** The session of a chain whose id is already known (a profile's): no request is sent. */
export function chainSession(
	url: string,
	chainId: number,
	options: SessionOptions = {},
): ChainSession {
	const transport = options.signer
		? signedHttp(url, { chainId, signer: options.signer }, options.http)
		: http(url, options.http);
	const chain = rpcChain(
		chainId,
		options.name?.(chainId) ?? `chain-${chainId}`,
		url,
	);
	return {
		url,
		chainId,
		chain,
		transport,
		publicClient: createPublicClient({ chain, transport }) as PublicClient,
		local: (LOCAL_CHAIN_IDS as readonly number[]).includes(chainId),
	};
}

/**
 * Reads the chain id, then opens the session. The read is never signed: a request signature covers
 * the chain id, so the first eth_chainId goes out as it is.
 */
export async function openChain(
	url: string,
	options: SessionOptions = {},
): Promise<ChainSession> {
	const chainId = await createPublicClient({
		transport: http(url, options.http),
	}).getChainId();
	return chainSession(url, chainId, options);
}

/** A wallet client on the session: a local account signs, an address is sent as it is (impersonation). */
export function walletFor(
	session: Pick<ChainSession, "chain" | "transport">,
	account: Account | Address,
): WalletClient<Transport, Chain, Account> {
	return createWalletClient({
		chain: session.chain,
		transport: session.transport,
		account,
	});
}

/** The anvil test client on the session (local chains and forks only). */
export function testClientFor(
	session: Pick<ChainSession, "chain" | "transport">,
): TestClient {
	return createTestClient({
		chain: session.chain,
		transport: session.transport,
		mode: "anvil",
	});
}
