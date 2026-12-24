import {
	bundlerChainSectionSchema,
	type ChainPolicy,
	type ChainType,
	type GianoDeployment,
	gianoAddresses,
	PAYMASTER_MIN_POST_OP_GAS_LIMIT,
	proxyDeployBlock,
	validateChainList,
	walletApiChainSchema,
} from "@appliedblockchain/giano-contracts";
import { z } from "zod";
import {
	CHAIN_CAP_FIELDS,
	CHAIN_LIST_FIELDS,
	CHAIN_POLICY_ENV,
	type ChainPolicyOverrides,
} from "../services/chain-policy.js";
import { addIssue, optionalPositiveBigint } from "./env-helpers.js";

/**
 * Which chains the deployment serves: the env var that says so (GIANO_CHAINS), the checks on it, the
 * refusal of the variables it replaced, and the resolved chain list the registry is built from.
 */

/**
 * A chain the deployment serves, with every address resolved. This is what the chain
 * registry is built from: one entry per chain, and NOTHING chain-bound lives outside it.
 */
export type ResolvedChain = {
	chainId: number;
	/** Human-readable — consent screens and platform admins never see a bare id (MC-81). */
	name: string;
	rpcUrl: string;
	bundlerUrl: string;
	entryPoint: `0x${string}`;
	factory: `0x${string}`;
	/**
	 * The wallet implementation `factory` must clone: GIANO_CHAINS `walletApi.implementation`, else
	 * the contracts registry. Unset only for a chain neither names (a local devnet); the factory's
	 * implementation is then still checked for release code and its EntryPoint.
	 */
	implementation?: `0x${string}`;
	sponsorshipPaymaster?: `0x${string}`;
	/**
	 * The block that deployed {@link sponsorshipPaymaster}, from the contracts registry, and only
	 * when the chain uses the registry's paymaster. On an RPC that refuses `eth_getStorageAt`, the
	 * walk through the proxy's `Upgraded` logs starts here instead of at block 0.
	 */
	sponsorshipPaymasterDeployBlock?: bigint;
	/**
	 * The chain's type as giano-bundler is configured for it: the entry's `bundler.chainType`, read
	 * from the same GIANO_CHAINS document. A configured `default` or `op-stack` is the answer for both
	 * services. With `auto`, each service checks the GasPriceOracle code through its own RPC:
	 * wallet-api through `rpcUrl`, giano-bundler through `bundler.rpcUrl` when it is set. Set
	 * `chainType` explicitly when the two URLs differ. Unset (a chain with no `bundler` section)
	 * means `auto`.
	 */
	chainType?: ChainType | "auto";
	/**
	 * What the deployment's configuration sets for this chain's relay policy: the descriptor's
	 * `walletApi.policy`, else a `USEROP_*` env var, field by field, each with its source. Every field
	 * it sets overrides the chain's stored policy (services/chain-policy.ts, design D2). Address-valued
	 * fields exist per chain only — the same address denotes different contracts on different chains
	 * (MC-61).
	 */
	policy: ChainPolicyOverrides;
};

/**
 * For a value the envSchema validation guarantees before its transform runs. Zod runs the
 * transform only on a config with no issues, so this throws only if the validation and the
 * transform disagree — a bug in this file, never an operator error.
 */
function unresolvedConfig(message: string): never {
	throw new Error(
		`config validation passed but the chain list cannot be built: ${message}`,
	);
}

/**
 * The variables that named one chain without GIANO_CHAINS, and the field of a GIANO_CHAINS entry
 * each one became. They are no longer read. The env schema drops a variable it does not declare, so
 * a deployment that still set one would start with a chain list that silently differs from what its
 * environment says: each is declared here only so that {@link checkChainEnv} can refuse it by name.
 */
export const REMOVED_CHAIN_ENV = {
	CHAIN_ID: "set `chainId` in the `GIANO_CHAINS` entry",
	RPC_URL: "set `rpcUrl` in the `GIANO_CHAINS` entry",
	BUNDLER_URL:
		"set `walletApi.bundlerUrl` in the `GIANO_CHAINS` entry, or `BUNDLER_BASE_URL` for a giano-bundler that serves every chain",
	ENTRYPOINT_ADDRESS: "set `entryPoint` in the `GIANO_CHAINS` entry",
	FACTORY_ADDRESS: "set `walletApi.factory` in the `GIANO_CHAINS` entry",
	IMPLEMENTATION_ADDRESS:
		"set `walletApi.implementation` in the `GIANO_CHAINS` entry",
	SPONSORSHIP_PAYMASTER_ADDRESS:
		"set `sponsorshipPaymaster` in the `GIANO_CHAINS` entry",
	USEROP_ALLOWED_TARGETS:
		"set `walletApi.policy.allowedTargets` in the `GIANO_CHAINS` entry",
	USEROP_ALLOWED_PAYMASTERS:
		"set `walletApi.policy.allowedPaymasters` in the `GIANO_CHAINS` entry",
} as const;

export type RemovedChainEnv = keyof typeof REMOVED_CHAIN_ENV;

const REMOVED_CHAIN_ENV_NAMES = Object.keys(
	REMOVED_CHAIN_ENV,
) as RemovedChainEnv[];

/** Declared as plain strings, whatever they hold: the value is never read, only its presence. */
const removedChainEnvFields = Object.fromEntries(
	REMOVED_CHAIN_ENV_NAMES.map((name) => [name, z.string().optional()]),
) as Record<RemovedChainEnv, z.ZodOptional<z.ZodString>>;

/** The parsed environment without the removed variables: they are checked, then dropped. */
export function withoutRemovedChainEnv<Env extends object>(
	env: Env,
): Omit<Env, RemovedChainEnv> {
	const kept = { ...env } as Record<string, unknown>;
	for (const name of REMOVED_CHAIN_ENV_NAMES) delete kept[name];
	return kept as Omit<Env, RemovedChainEnv>;
}

/** The env vars that name the chains, in the order the env schema lists them. */
export const chainEnvFields = {
	/**
	 * The chains this deployment serves (MC-46): the backend chain document giano-bundler reads
	 * too, one entry per chain — `[{ "chainId": 8453, "name": "Base", "rpcUrl": "…",
	 * "walletApi": { … }, "bundler": { … } }, …]` (packages/contracts/chains.ts). Required, and
	 * the only way to name a chain: a deployment that serves one chain lists one entry (MC-47).
	 */
	GIANO_CHAINS: z
		.string()
		.optional()
		.transform((raw, ctx) => {
			if (!raw) return undefined;
			let json: unknown;
			try {
				json = JSON.parse(raw);
			} catch (error) {
				ctx.addIssue({
					code: z.ZodIssueCode.custom,
					message: `not valid JSON: ${(error as Error).message}`,
					fatal: true,
				});
				return z.NEVER;
			}
			// Fatal, so the cross-field checks below never see a list that failed to parse.
			const parsed = z.array(walletApiChainSchema).safeParse(json);
			if (!parsed.success) {
				for (const issue of parsed.error.issues) {
					ctx.addIssue({
						code: z.ZodIssueCode.custom,
						message: `${issue.path.join(".") || "(root)"}: ${issue.message}`,
						fatal: true,
					});
				}
				return z.NEVER;
			}
			return parsed.data;
		}),

	/**
	 * The giano-bundler serving the chains, e.g. `http://bundler:4337`. Each chain submits to
	 * `<BUNDLER_BASE_URL>/<chainId>` unless its `walletApi.bundlerUrl` names another.
	 */
	BUNDLER_BASE_URL: z
		.string()
		.url()
		.optional()
		.transform((v) => v?.replace(/\/+$/, "")),

	...removedChainEnvFields,
};

/** The env vars that override every chain's Relay Policy, in the order the env schema lists them. */
export const relayPolicyEnvFields = {
	/**
	 * Relay Policy overrides. Each chain's Relay Policy lives in the database and is edited in the
	 * console (services/chain-policy.ts); a variable set here overrides that field on every chain
	 * whose GIANO_CHAINS descriptor does not set it. No defaults: an unset variable overrides
	 * nothing. What each cap protects: README, "Relay policy".
	 */
	USEROP_MAX_CALL_GAS: optionalPositiveBigint,
	USEROP_MAX_VERIFICATION_GAS: optionalPositiveBigint,
	USEROP_MAX_PRE_VERIFICATION_GAS: optionalPositiveBigint,
	USEROP_MAX_PAYMASTER_VERIFICATION_GAS: optionalPositiveBigint,
	// At least the paymaster's post-op minimum: a lower cap refuses every sponsored operation.
	USEROP_MAX_PAYMASTER_POST_OP_GAS: z.preprocess(
		(value) => (value === "" ? undefined : value),
		z.coerce
			.bigint()
			.min(
				PAYMASTER_MIN_POST_OP_GAS_LIMIT,
				`must be at least ${PAYMASTER_MIN_POST_OP_GAS_LIMIT}: the paymaster requires that much post-op gas, so a lower cap refuses every sponsored operation`,
			)
			.optional(),
	),
	USEROP_MAX_FEE_PER_GAS: optionalPositiveBigint,
	USEROP_MAX_PRIORITY_FEE_PER_GAS: optionalPositiveBigint,
};

/** What the chain checks and the chain list read from the parsed environment. */
export type ChainEnv = z.output<z.ZodObject<typeof chainEnvFields>> &
	z.output<z.ZodObject<typeof relayPolicyEnvFields>>;

/**
 * The cross-field checks on the chain configuration. Returns false when the configuration is too
 * incomplete for the checks that follow it in the env schema, which are then skipped.
 */
export function checkChainEnv(env: ChainEnv, ctx: z.RefinementCtx): boolean {
	// An empty value is a variable a compose file or a chart left blank: it says nothing, so it is
	// not refused.
	let removed = false;
	for (const name of REMOVED_CHAIN_ENV_NAMES) {
		if (!env[name]?.trim()) continue;
		removed = true;
		addIssue(
			ctx,
			name,
			`\`${name}\` is no longer read: ${REMOVED_CHAIN_ENV[name]}`,
		);
	}

	if (!env.GIANO_CHAINS) {
		addIssue(
			ctx,
			"GIANO_CHAINS",
			"GIANO_CHAINS must be set: a JSON list with one entry per chain the deployment serves",
		);
		return false;
	}
	if (removed) return false;

	const { errors } = validateChainList(env.GIANO_CHAINS);
	for (const message of errors) {
		addIssue(ctx, "GIANO_CHAINS", message);
	}
	for (const descriptor of env.GIANO_CHAINS) {
		const registry = gianoAddresses[descriptor.chainId];
		if (!descriptor.entryPoint && !registry) {
			addIssue(
				ctx,
				"GIANO_CHAINS",
				`chain ${descriptor.chainId}: entryPoint required — the chain is not in the giano-contracts address registry`,
			);
		}
		if (!descriptor.walletApi.factory && !registry) {
			addIssue(
				ctx,
				"GIANO_CHAINS",
				`chain ${descriptor.chainId}: walletApi.factory required — the chain is not in the giano-contracts address registry`,
			);
		}
		if (!descriptor.walletApi.bundlerUrl) {
			if (descriptor.bundler?.enabled === false) {
				addIssue(
					ctx,
					"GIANO_CHAINS",
					`chain ${descriptor.chainId}: bundler.enabled is false, so walletApi.bundlerUrl must name the bundler that serves it`,
				);
			} else if (!env.BUNDLER_BASE_URL) {
				addIssue(
					ctx,
					"BUNDLER_BASE_URL",
					`required: chain ${descriptor.chainId} names no walletApi.bundlerUrl`,
				);
			}
		}
	}
	return true;
}

/**
 * The chain list, one entry per GIANO_CHAINS descriptor (MC-132): a deployment that serves one
 * chain is the case N = 1, not a separate mode. Runs only on an environment {@link checkChainEnv}
 * accepted.
 */
export function resolveChains(env: ChainEnv): ResolvedChain[] {
	const descriptors =
		env.GIANO_CHAINS ?? unresolvedConfig("GIANO_CHAINS is not set");

	// Field by field: the descriptor's `walletApi.policy`, else the env var when set (the caps only:
	// an address list is per chain, MC-61). An empty list in a descriptor has always meant "any
	// address" and still does (G6).
	const resolvePolicy = (
		policy: ChainPolicy | undefined,
	): ChainPolicyOverrides => {
		const overrides: ChainPolicyOverrides = {};
		for (const field of CHAIN_CAP_FIELDS) {
			const own = policy?.[field];
			const envName = CHAIN_POLICY_ENV[field] as keyof ChainEnv;
			const fromEnv = env[envName] as bigint | undefined;
			if (own)
				overrides[field] = { value: BigInt(own), source: "GIANO_CHAINS" };
			else if (fromEnv !== undefined)
				overrides[field] = { value: fromEnv, source: envName };
		}
		for (const field of CHAIN_LIST_FIELDS) {
			const own = policy?.[field];
			if (own === undefined) continue;
			overrides[field] = {
				value:
					own === "any" || own.length === 0
						? "any"
						: own.map((a) => a.toLowerCase()),
				source: "GIANO_CHAINS",
			};
		}
		return overrides;
	};

	return descriptors.map((descriptor) => {
		const registry = gianoAddresses[descriptor.chainId];
		const { walletApi } = descriptor;
		return {
			chainId: descriptor.chainId,
			name: descriptor.name,
			rpcUrl: descriptor.rpcUrl,
			bundlerUrl:
				walletApi.bundlerUrl ?? `${env.BUNDLER_BASE_URL}/${descriptor.chainId}`,
			entryPoint: (descriptor.entryPoint ??
				registry?.entryPoint ??
				unresolvedConfig(
					`chain ${descriptor.chainId} has no entryPoint`,
				)) as `0x${string}`,
			factory: (walletApi.factory ??
				registry?.factory ??
				unresolvedConfig(
					`chain ${descriptor.chainId} has no factory`,
				)) as `0x${string}`,
			// The registry's implementation pairs with the registry's factory only. A custom
			// factory without an explicit implementation is checked against the one it reports.
			implementation: (walletApi.implementation ??
				(walletApi.factory ? undefined : registry?.implementation)) as
				| `0x${string}`
				| undefined,
			sponsorshipPaymaster: (descriptor.sponsorshipPaymaster ??
				registry?.sponsorshipPaymaster) as `0x${string}` | undefined,
			sponsorshipPaymasterDeployBlock: registryDeployBlock(
				descriptor.sponsorshipPaymaster,
				registry,
			),
			chainType: bundlerChainType(descriptor.bundler),
			policy: resolvePolicy(walletApi.policy),
		};
	});
}

/**
 * The registry's deployment block for its sponsorship paymaster, when the chain uses that paymaster:
 * `configured` is unset, or names the same address. Undefined otherwise. The rule is
 * `proxyDeployBlock`'s: a block that belongs to another proxy would start the log walk past that
 * proxy's upgrades.
 */
function registryDeployBlock(
	configured: `0x${string}` | undefined,
	registry: GianoDeployment | undefined,
): bigint | undefined {
	return proxyDeployBlock(configured ?? registry?.sponsorshipPaymaster, {
		address: registry?.sponsorshipPaymaster,
		blockNumber: registry?.sponsorshipPaymasterDeployBlock,
	});
}

/**
 * The entry's `bundler.chainType`, for wallet-api's gasless check. wallet-api holds the bundler's
 * section as-is, unvalidated: giano-bundler validates it strictly and refuses to boot on a bad value,
 * so a value wallet-api cannot read is left to `auto` rather than refused here. With
 * `bundler.enabled: false`, giano-bundler does not serve the chain and never checks the value, so it
 * is not trusted either: wallet-api detects the type.
 */
function bundlerChainType(
	section: Record<string, unknown> | undefined,
): ChainType | "auto" {
	if (section?.enabled === false) return "auto";
	const parsed = bundlerChainSectionSchema.shape.chainType.safeParse(
		section?.chainType,
	);
	return parsed.success ? parsed.data : "auto";
}
