import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { Address, Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";

const here = dirname(fileURLToPath(import.meta.url));
export const repoRoot = resolve(here, "../../../..");
export const appRoot = resolve(here, "../..");

const env = (name: string, fallback: string) => process.env[name] ?? fallback;

/**
 * The example runs against the e2e stack with its `legacy` profile (see README.md). Every value has
 * the stack's default and can be overridden. Server-to-server calls use loopback addresses; the
 * browser only ever sees public names.
 */
export const settings = {
	port: Number(env("PORT", "4420")),
	appOrigin: env("APP_ORIGIN", "http://escrow.localhost"),
	walletUrl: env("GIANO_WALLET_URL", "http://wallet.localhost"),
	rpcUrl: env("RPC_URL", "http://127.0.0.1:8545"),
	bundlerV07Url: env("BUNDLER_V07_URL", "http://127.0.0.1:4380"),
	walletApiUrl: env("GIANO_WALLET_API_URL", "http://127.0.0.1:8080"),
	/** The tenant's admin key: server-side only. The e2e stack's stock tenant key by default. */
	tenantAdminKey: env("GIANO_TENANT_ADMIN_KEY", "e2e-admin-key-stock"),
	chainId: Number(env("CHAIN_ID", "31337")),
	chainName: env("CHAIN_NAME", "Devnet A"),
	dataDir: env("DATA_DIR", resolve(appRoot, ".data")),
};

/**
 * The app's operator, which opens escrows and mints demo dollars: anvil account 6, the only account
 * the escrow factory accepts (e2e/devnet/legacy/build.mjs). A well-known test key, never a secret.
 */
export const operator = privateKeyToAccount(
	"0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e",
);
/** Who every escrow pays: anvil account 5. */
export const freelancer: Address = "0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc";

type LegacyContracts = {
	contracts: Record<
		string,
		{ address: Address; abi: unknown[]; initCode: Hex }
	>;
};
type DevnetAddresses = {
	entryPoint: Address;
	implementation: Address;
	sponsorshipPaymaster: Address;
};

const legacy = JSON.parse(
	readFileSync(resolve(repoRoot, "e2e/devnet/legacy/contracts.json"), "utf8"),
) as LegacyContracts;
const devnet = JSON.parse(
	readFileSync(resolve(repoRoot, "e2e/devnet/addresses.json"), "utf8"),
) as DevnetAddresses;

const addressOf = (name: string) => {
	const contract = legacy.contracts[name];
	if (!contract)
		throw new Error(`e2e/devnet/legacy/contracts.json has no ${name}`);
	return contract.address;
};

export const addresses = {
	firstGeneration: {
		factory: addressOf("legacyFactory"),
		implementation: addressOf("legacyWalletImplementation"),
		entryPoint: addressOf("entryPointV07"),
	},
	nextGen: {
		implementation: devnet.implementation,
		entryPoint: devnet.entryPoint,
		paymaster: devnet.sponsorshipPaymaster,
	},
	dollar: addressOf("demoDollar"),
	escrowFactory: addressOf("escrowFactory"),
};
