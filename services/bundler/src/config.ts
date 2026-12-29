import {
	bundlerChainSchema,
	type ChainType,
	ENTRY_POINT_ADDRESS,
	gianoAddresses,
	validateChainList,
} from "@appliedblockchain/giano-contracts";
import { type Address, getAddress, type Hex, isAddress, isHex } from "viem";
import {
	mnemonicToAccount,
	type PrivateKeyAccount,
	privateKeyToAccount,
} from "viem/accounts";
import { z } from "zod";

/** The well-known Anvil account 0 key — never legitimate outside a devnet. */
export const ANVIL_KEY =
	"0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

/** The public Anvil/Hardhat test mnemonic that ANVIL_KEY and its sibling dev keys derive from. */
export const TEST_MNEMONIC =
	"test test test test test test test test test test test junk";

/**
 * Addresses of the first 20 accounts of TEST_MNEMONIC: Hardhat's default funded accounts
 * (count 20). Anvil's default 10 accounts are the first 10 of these.
 */
export const WELL_KNOWN_DEV_ADDRESSES: ReadonlySet<Address> = new Set(
	Array.from(
		{ length: 20 },
		(_, addressIndex) =>
			mnemonicToAccount(TEST_MNEMONIC, { addressIndex }).address,
	),
);
export const DEFAULT_ENTRYPOINT: Address = ENTRY_POINT_ADDRESS;

/** The shortest BUNDLER_AUTH_TOKEN accepted: 32 characters of a random value is at least 128 bits. */
export const AUTH_TOKEN_MIN_LENGTH = 32;
/** Words a copied example leaves in a value. A random token of any encoding holds none of them. */
const AUTH_TOKEN_PLACEHOLDERS = [
	"changeme",
	"change-me",
	"change_me",
	"placeholder",
	"example",
	"password",
	"your-token",
	"your_token",
	"bundler-auth-token",
	"bundler_auth_token",
];

/**
 * Why a BUNDLER_AUTH_TOKEN is refused, or undefined when it is acceptable. The messages never
 * quote the value. A token that is short, a repeated character or a copied placeholder would be
 * the only thing between a caller inside the network and the executor keys' balance, so it is
 * refused at boot, as a well-known Anvil key is.
 */
export function authTokenProblem(token: string): string | undefined {
	if (token.length < AUTH_TOKEN_MIN_LENGTH)
		return `must be at least ${AUTH_TOKEN_MIN_LENGTH} characters`;
	// It travels in an Authorization header: visible ASCII, no spaces.
	if (!/^[\x21-\x7e]+$/.test(token))
		return "must be printable ASCII without spaces (it is sent in an Authorization header)";
	if (new Set(token).size < 8)
		return "is too repetitive to be a secret: generate a random value";
	const lower = token.toLowerCase();
	if (AUTH_TOKEN_PLACEHOLDERS.some((word) => lower.includes(word)))
		return "looks like a placeholder: generate a random value";
	return undefined;
}

export class ConfigError extends Error {}

/** Decided in giano-contracts, the one place wallet-api decides it too. */
export type { ChainType };

/** One chain this process serves, resolved from its GIANO_CHAINS entry. */
export type ChainConfig = {
	chainId: number;
	name: string;
	/** The entry's `bundler.rpcUrl`, else its shared `rpcUrl`. */
	rpcUrl: string;
	/** The entry's `bundler.lookupRpcUrl`: where the receipt and by-hash lookups read. Absent means `rpcUrl`. */
	lookupRpcUrl?: string;
	entryPoint: Address;
	/** 'auto' resolves when the chain connects: OP-stack when the GasPriceOracle predeploy has code. */
	chainType: ChainType | "auto";
	/** Where to look for an operation's UserOperationEvent when this process did not submit it. */
	maxBlockRange: bigint;
	/** False when the RPC refuses eth_call state overrides: estimation returns fixed limits. Absent means true. */
	stateOverride?: boolean;
	/**
	 * The deployment's own paymasters, never banned for an on-chain revert: the entry's
	 * `sponsorshipPaymaster` (or its registry default) and `bundler.trustedPaymasters`. Absent means none.
	 */
	trustedPaymasters?: Address[];
	/**
	 * The deployment's own account factory: the entry's `walletApi.factory`, else the registry's for
	 * the chain. It is the only factory an operation may name (`eth_sendUserOperation` refuses any
	 * other, as wallet-api's `factory-binding` rule does), and it is never banned for an on-chain
	 * revert. Absent means none: every operation that names a factory is then refused.
	 */
	trustedFactories?: Address[];
};

export type BundlerConfig = {
	chains: ChainConfig[];
	/** One lane per key on every chain: nonces are per chain, so a key is safely shared across them. */
	executors: PrivateKeyAccount[];
	port: number;
	host: string;
	/**
	 * BUNDLER_AUTH_TOKEN: when set, every JSON-RPC request must carry it as a bearer token. Absent
	 * means the JSON-RPC surface accepts any caller that can reach the port.
	 */
	authToken?: string;
	/** How long a submission may sit unmined before it is sent again. */
	resubmitTimeoutMs: number;
	/** Re-sends before the nonce is cancelled and the operation given up. */
	maxReplacements: number;
	/**
	 * The least maxPriorityFeePerGas accepted, in percent of the chain's current tip
	 * (`eth_maxPriorityFeePerGas`; the gas price on a legacy chain). Below it, the operation would
	 * likely sit unmined until the executor pays to cancel it.
	 */
	minPriorityFeePercent: number;
	pollIntervalMs: number;
	logLevel: string;
	warnings: string[];
};

/**
 * Single-chain settings from before GIANO_CHAINS. Refused rather than ignored: a deployment still
 * carrying them was configured for a bundler that no longer exists, and should say so at boot.
 */
const RETIRED = [
	"BUNDLER_RPC_URL",
	"BUNDLER_ENTRYPOINT",
	"BUNDLER_CHAIN_TYPE",
	"BUNDLER_MAX_BLOCK_RANGE",
	"ALTO_RPC_URL",
	"ALTO_EXECUTOR_PRIVATE_KEYS",
	"ALTO_ENTRYPOINTS",
	"ALTO_PORT",
	"ALTO_SAFE_MODE",
	"ALTO_UTILITY_PRIVATE_KEY",
] as const;

const positiveInt = (name: string) =>
	z.coerce
		.number({ error: `${name} must be a number` })
		.int(`${name} must be a positive integer`)
		.positive(`${name} must be a positive integer`);

const schema = z.object({
	GIANO_CHAINS: z.string({
		error: (issue) =>
			issue.input === undefined
				? "GIANO_CHAINS is required (the backend chain document wallet-api reads too, see packages/contracts/chains.ts)"
				: undefined,
	}),
	BUNDLER_EXECUTOR_PRIVATE_KEYS: z.string({
		error: (issue) =>
			issue.input === undefined
				? "BUNDLER_EXECUTOR_PRIVATE_KEYS is required (executor keys sign the handleOps transactions)"
				: undefined,
	}),
	BUNDLER_PORT: positiveInt("BUNDLER_PORT").default(4337),
	BUNDLER_HOST: z.string().default("0.0.0.0"),
	BUNDLER_AUTH_TOKEN: z.string().optional(),
	BUNDLER_RESUBMIT_TIMEOUT_SECONDS: positiveInt(
		"BUNDLER_RESUBMIT_TIMEOUT_SECONDS",
	).default(30),
	BUNDLER_MAX_REPLACEMENTS: z.coerce.number().int().min(0).default(3),
	BUNDLER_MIN_PRIORITY_FEE_PERCENT: z.coerce
		.number({ error: "BUNDLER_MIN_PRIORITY_FEE_PERCENT must be a number" })
		.int("BUNDLER_MIN_PRIORITY_FEE_PERCENT must be an integer from 0 to 100")
		.min(0, "BUNDLER_MIN_PRIORITY_FEE_PERCENT must be an integer from 0 to 100")
		.max(
			100,
			"BUNDLER_MIN_PRIORITY_FEE_PERCENT must be an integer from 0 to 100",
		)
		.default(50),
	BUNDLER_POLL_INTERVAL_MS: positiveInt("BUNDLER_POLL_INTERVAL_MS").default(
		1000,
	),
	BUNDLER_LOG_LEVEL: z
		.enum(["fatal", "error", "warn", "info", "debug", "trace"])
		.default("info"),
	GIANO_DEV_MODE: z.string().default("false"),
});

export function loadConfig(
	env: Record<string, string | undefined> = process.env,
): BundlerConfig {
	const warnings: string[] = [];
	const resolved: Record<string, string | undefined> = { ...env };
	// Empty strings are what an unset compose/helm interpolation produces: treat them as unset.
	for (const key of Object.keys(resolved))
		if (resolved[key] === "") delete resolved[key];

	const retired = RETIRED.filter((name) => resolved[name] !== undefined);
	if (retired.length > 0) {
		throw new ConfigError(
			`FATAL: no longer read: ${retired.join(", ")} — chains are configured by GIANO_CHAINS and executors by BUNDLER_EXECUTOR_PRIVATE_KEYS`,
		);
	}

	const parsed = schema.safeParse(resolved);
	if (!parsed.success) {
		throw new ConfigError(
			`FATAL: ${parsed.error.issues.map((issue) => issue.message).join("; ")}`,
		);
	}
	const values = parsed.data;

	const keys = values.BUNDLER_EXECUTOR_PRIVATE_KEYS.split(",")
		.map((key) => key.trim())
		.filter(Boolean);
	if (keys.length === 0)
		throw new ConfigError("FATAL: BUNDLER_EXECUTOR_PRIVATE_KEYS is empty");
	for (const key of keys) {
		if (!isHex(key) || key.length !== 66)
			throw new ConfigError(
				"FATAL: every executor key must be a 32-byte 0x-prefixed hex string",
			);
	}
	if (new Set(keys.map((key) => key.toLowerCase())).size !== keys.length) {
		throw new ConfigError(
			"FATAL: BUNDLER_EXECUTOR_PRIVATE_KEYS lists the same key twice",
		);
	}

	const executors = keys.map((key) => privateKeyToAccount(key as Hex));
	if (
		executors.some((executor) => WELL_KNOWN_DEV_ADDRESSES.has(executor.address))
	) {
		if (values.GIANO_DEV_MODE !== "true") {
			throw new ConfigError(
				"FATAL: refusing to start with a well-known Anvil key outside dev mode (set GIANO_DEV_MODE=true for local devnets only)",
			);
		}
		warnings.push(
			"running with a well-known Anvil key (GIANO_DEV_MODE=true) — never do this against a real chain",
		);
	}

	if (values.BUNDLER_AUTH_TOKEN !== undefined) {
		const problem = authTokenProblem(values.BUNDLER_AUTH_TOKEN);
		if (problem) throw new ConfigError(`FATAL: BUNDLER_AUTH_TOKEN ${problem}`);
	}

	return {
		chains: parseChains(values.GIANO_CHAINS),
		executors,
		port: values.BUNDLER_PORT,
		host: values.BUNDLER_HOST,
		authToken: values.BUNDLER_AUTH_TOKEN,
		resubmitTimeoutMs: values.BUNDLER_RESUBMIT_TIMEOUT_SECONDS * 1000,
		maxReplacements: values.BUNDLER_MAX_REPLACEMENTS,
		minPriorityFeePercent: values.BUNDLER_MIN_PRIORITY_FEE_PERCENT,
		pollIntervalMs: values.BUNDLER_POLL_INTERVAL_MS,
		logLevel: values.BUNDLER_LOG_LEVEL,
		warnings,
	};
}

/**
 * The factory the deployment's wallets come from. `walletApi` is wallet-api's section, which this
 * service does not validate, so a value that is not an address is passed over, not refused. Any
 * letter case is taken, as wallet-api takes it: the two must name the same factory, or this
 * service would refuse the wallet deployments wallet-api relays.
 */
function ownFactory(entry: {
	chainId: number;
	walletApi?: Record<string, unknown>;
}): Address | undefined {
	const configured = entry.walletApi?.factory;
	const factory =
		typeof configured === "string" && isAddress(configured, { strict: false })
			? configured
			: gianoAddresses[entry.chainId]?.factory;
	return factory === undefined ? undefined : getAddress(factory);
}

/** The chains to serve: every GIANO_CHAINS entry whose `bundler.enabled` is not false. */
function parseChains(raw: string): ChainConfig[] {
	let json: unknown;
	try {
		json = JSON.parse(raw);
	} catch (error) {
		throw new ConfigError(
			`FATAL: GIANO_CHAINS is not valid JSON: ${(error as Error).message}`,
		);
	}
	const parsed = z.array(bundlerChainSchema).safeParse(json);
	if (!parsed.success) {
		const issues = parsed.error.issues.map(
			(issue) => `${issue.path.join(".") || "(root)"}: ${issue.message}`,
		);
		throw new ConfigError(`FATAL: GIANO_CHAINS: ${issues.join("; ")}`);
	}
	const { errors } = validateChainList(parsed.data);
	if (errors.length > 0)
		throw new ConfigError(`FATAL: GIANO_CHAINS: ${errors.join("; ")}`);

	const chains = parsed.data
		.filter((entry) => entry.bundler.enabled)
		.map((entry) => ({
			chainId: entry.chainId,
			name: entry.name,
			rpcUrl: entry.bundler.rpcUrl ?? entry.rpcUrl,
			lookupRpcUrl: entry.bundler.lookupRpcUrl,
			entryPoint: getAddress(
				entry.entryPoint ??
					gianoAddresses[entry.chainId]?.entryPoint ??
					DEFAULT_ENTRYPOINT,
			),
			chainType: entry.bundler.chainType,
			maxBlockRange: BigInt(entry.bundler.maxBlockRange),
			stateOverride: entry.bundler.stateOverride,
			trustedPaymasters: [
				...new Set(
					[
						entry.sponsorshipPaymaster ??
							gianoAddresses[entry.chainId]?.sponsorshipPaymaster,
						...entry.bundler.trustedPaymasters,
					]
						.filter((address) => address !== undefined)
						.map((address) => getAddress(address)),
				),
			],
			trustedFactories: [ownFactory(entry)].filter(
				(address) => address !== undefined,
			),
		}));
	if (chains.length === 0)
		throw new ConfigError(
			"FATAL: GIANO_CHAINS enables no chain for this bundler (every entry has bundler.enabled false)",
		);
	return chains;
}
