import {
	bundlerChainSchema,
	type ChainType,
	ENTRY_POINT_ADDRESS,
	gianoAddresses,
	validateChainList,
} from "@appliedblockchain/giano-contracts";
import { type Address, getAddress, type Hex, isHex } from "viem";
import { mnemonicToAccount, privateKeyToAccount } from "viem/accounts";
import { z } from "zod";
import { KMS_KEY_ARN_FORMAT, parseKmsKeyArn } from "./kms-key-arn.js";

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
};

/** Where the executor keys live (OpenSpec `hsm-signing-keys`, design D3). */
export type ExecutorKind = "local" | "hsm";

/**
 * One executor key, as configured. `index.ts` turns it into a lane: a local key at once, a KMS key with
 * a network call for its address, so `loadConfig` stays synchronous and makes no network call.
 */
export type ExecutorDescription =
	| { kind: "local"; privateKey: Hex }
	/** A KMS key ARN (`BUNDLER_EXECUTOR_KEY_REFS`). Its private key never enters the process. */
	| { kind: "hsm"; keyRef: string };

export type BundlerConfig = {
	chains: ChainConfig[];
	executorKind: ExecutorKind;
	/** One lane per key on every chain: nonces are per chain, so a key is safely shared across them. */
	executors: ExecutorDescription[];
	port: number;
	host: string;
	/** How long a submission may sit unmined before it is re-priced. */
	resubmitTimeoutMs: number;
	/** Re-pricings before the nonce is cancelled and the operation given up. */
	maxReplacements: number;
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
	BUNDLER_EXECUTOR_KIND: z
		.enum(["local", "hsm"], {
			error: "BUNDLER_EXECUTOR_KIND must be local or hsm",
		})
		.default("local"),
	BUNDLER_EXECUTOR_PRIVATE_KEYS: z.string().optional(),
	BUNDLER_EXECUTOR_KEY_REFS: z.string().optional(),
	BUNDLER_PORT: positiveInt("BUNDLER_PORT").default(4337),
	BUNDLER_HOST: z.string().default("0.0.0.0"),
	BUNDLER_RESUBMIT_TIMEOUT_SECONDS: positiveInt(
		"BUNDLER_RESUBMIT_TIMEOUT_SECONDS",
	).default(30),
	BUNDLER_MAX_REPLACEMENTS: z.coerce.number().int().min(0).default(3),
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
			`FATAL: no longer read: ${retired.join(", ")} — chains are configured by GIANO_CHAINS and executors by BUNDLER_EXECUTOR_PRIVATE_KEYS or BUNDLER_EXECUTOR_KEY_REFS`,
		);
	}

	const parsed = schema.safeParse(resolved);
	if (!parsed.success) {
		throw new ConfigError(
			`FATAL: ${parsed.error.issues.map((issue) => issue.message).join("; ")}`,
		);
	}
	const values = parsed.data;

	const executors =
		values.BUNDLER_EXECUTOR_KIND === "hsm"
			? hsmExecutors(values)
			: localExecutors(values, warnings);

	return {
		chains: parseChains(values.GIANO_CHAINS),
		executorKind: values.BUNDLER_EXECUTOR_KIND,
		executors,
		port: values.BUNDLER_PORT,
		host: values.BUNDLER_HOST,
		resubmitTimeoutMs: values.BUNDLER_RESUBMIT_TIMEOUT_SECONDS * 1000,
		maxReplacements: values.BUNDLER_MAX_REPLACEMENTS,
		pollIntervalMs: values.BUNDLER_POLL_INTERVAL_MS,
		logLevel: values.BUNDLER_LOG_LEVEL,
		warnings,
	};
}

/** `BUNDLER_EXECUTOR_KIND=local` (the default): private keys from `BUNDLER_EXECUTOR_PRIVATE_KEYS`. */
function localExecutors(
	values: z.infer<typeof schema>,
	warnings: string[],
): ExecutorDescription[] {
	if (values.BUNDLER_EXECUTOR_KEY_REFS !== undefined) {
		throw new ConfigError(
			"FATAL: BUNDLER_EXECUTOR_KEY_REFS is set but BUNDLER_EXECUTOR_KIND is local: set BUNDLER_EXECUTOR_KIND=hsm to sign with KMS keys, or unset BUNDLER_EXECUTOR_KEY_REFS",
		);
	}
	if (values.BUNDLER_EXECUTOR_PRIVATE_KEYS === undefined) {
		throw new ConfigError(
			"FATAL: BUNDLER_EXECUTOR_PRIVATE_KEYS is required (executor keys sign the handleOps transactions), or set BUNDLER_EXECUTOR_KIND=hsm with BUNDLER_EXECUTOR_KEY_REFS",
		);
	}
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

	if (
		keys.some((key) =>
			WELL_KNOWN_DEV_ADDRESSES.has(privateKeyToAccount(key as Hex).address),
		)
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
	return keys.map((key) => ({ kind: "local", privateKey: key as Hex }));
}

/**
 * `BUNDLER_EXECUTOR_KIND=hsm`: AWS KMS key ARNs from `BUNDLER_EXECUTOR_KEY_REFS`, one per lane. No
 * private key may be configured alongside them (design D3).
 */
function hsmExecutors(values: z.infer<typeof schema>): ExecutorDescription[] {
	if (values.BUNDLER_EXECUTOR_PRIVATE_KEYS !== undefined) {
		throw new ConfigError(
			"FATAL: BUNDLER_EXECUTOR_KIND=hsm and BUNDLER_EXECUTOR_PRIVATE_KEYS are both set: an hsm bundler signs with KMS keys only, so unset BUNDLER_EXECUTOR_PRIVATE_KEYS",
		);
	}
	if (values.BUNDLER_EXECUTOR_KEY_REFS === undefined) {
		throw new ConfigError(
			"FATAL: BUNDLER_EXECUTOR_KEY_REFS is required with BUNDLER_EXECUTOR_KIND=hsm (one KMS key ARN per lane, comma-separated)",
		);
	}
	const refs = values.BUNDLER_EXECUTOR_KEY_REFS.split(",")
		.map((ref) => ref.trim())
		.filter(Boolean);
	if (refs.length === 0)
		throw new ConfigError("FATAL: BUNDLER_EXECUTOR_KEY_REFS is empty");
	refs.forEach((ref, index) => {
		// The value is not echoed: a mistaken entry could be a private key.
		if (!parseKmsKeyArn(ref))
			throw new ConfigError(
				`FATAL: BUNDLER_EXECUTOR_KEY_REFS entry ${index + 1} is not a KMS key ARN (${KMS_KEY_ARN_FORMAT}); an alias ARN is not accepted`,
			);
	});
	if (new Set(refs).size !== refs.length) {
		throw new ConfigError(
			"FATAL: BUNDLER_EXECUTOR_KEY_REFS lists the same key ARN twice",
		);
	}
	return refs.map((keyRef) => ({ kind: "hsm", keyRef }));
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
		}));
	if (chains.length === 0)
		throw new ConfigError(
			"FATAL: GIANO_CHAINS enables no chain for this bundler (every entry has bundler.enabled false)",
		);
	return chains;
}
