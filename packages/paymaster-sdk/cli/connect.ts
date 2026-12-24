import {
	type Address,
	type Chain,
	createPublicClient,
	createWalletClient,
	defineChain,
	type Hex,
	type HttpTransport,
	http,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { GianoPaymasterClient, PaymasterSdkError } from "../src/index";
import { FORMER_ENV, PAYMASTER_ENV } from "./flags";

/**
 * The bootstrap the operator CLI and the SDK walkthrough (`demo/cli.ts`) share: an RPC endpoint to
 * a chain, a private key to a signer, and an address (or the registry) to a paymaster client.
 *
 * The key is read by the caller and turned into a signer here. The SDK is handed a wallet client
 * that can already sign and never sees the key itself — the same seam a browser wallet or a KMS
 * uses.
 */

/** Anvil's first account. Deterministic, funded, and never used anywhere real. */
export const ANVIL_KEY =
	"0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

/** Anvil's chain id: the one chain where {@link ANVIL_KEY} is a fallback. */
export const LOCAL_CHAIN_ID = 31337;

/**
 * Stops when a variable that is no longer read holds a value, naming the one that replaced it.
 * Called before anything is sent: a key under the former name would otherwise be passed over for
 * anvil's, and a timelock under it would be checked as "no timelock configured".
 */
export function refuseFormerEnv(
	env: Record<string, string | undefined> = process.env,
): void {
	for (const [former, current] of Object.entries(FORMER_ENV)) {
		if (env[former])
			throw new PaymasterSdkError(
				`${former} is set, and is no longer read: set ${current} instead.`,
			);
	}
}

export type Connection = {
	rpcUrl: string;
	chainId: number;
	/** True on a local devnet ({@link LOCAL_CHAIN_ID}). */
	isLocal: boolean;
	chain: Chain;
	transport: HttpTransport;
	publicClient: GianoPaymasterClient["publicClient"];
};

/**
 * Connects to `--rpc`, else `RPC_URL`, else a local node, and asks it for its chain id: one
 * request, made through a minimal client, before the real ones are built with the answer.
 */
export async function connect(
	rpcFlag: string | undefined,
): Promise<Connection> {
	const rpcUrl = rpcFlag ?? process.env.RPC_URL ?? "http://localhost:8545";
	const transport = http(rpcUrl);
	const chainId = await createPublicClient({ transport }).getChainId();

	const chain: Chain = defineChain({
		id: chainId,
		name: `chain-${chainId}`,
		nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
		rpcUrls: { default: { http: [rpcUrl] } },
	});
	return {
		rpcUrl,
		chainId,
		isLocal: chainId === LOCAL_CHAIN_ID,
		chain,
		transport,
		publicClient: createPublicClient({ chain, transport }),
	};
}

/** A signer for `key`, and the wallet client the SDK is given in its place. */
export function signerFor(
	{ chain, transport }: Pick<Connection, "chain" | "transport">,
	key: Hex,
): {
	address: Address;
	walletClient: NonNullable<GianoPaymasterClient["walletClient"]>;
} {
	const signer = privateKeyToAccount(key);
	return {
		address: signer.address,
		walletClient: createWalletClient({ account: signer, chain, transport }),
	};
}

/**
 * The paymaster client: at `--paymaster`, else `SPONSORSHIP_PAYMASTER_ADDRESS`, else the address
 * the contracts registry has for the chain.
 */
export function paymasterAt(
	{ publicClient }: Pick<Connection, "publicClient">,
	addressFlag: string | undefined,
	walletClient: GianoPaymasterClient["walletClient"],
): Promise<GianoPaymasterClient> | GianoPaymasterClient {
	const address = (addressFlag ?? process.env[PAYMASTER_ENV]) as
		| Address
		| undefined;
	return address
		? new GianoPaymasterClient({ address, publicClient, walletClient })
		: GianoPaymasterClient.fromRegistry({ publicClient, walletClient });
}
