import {
	bundlerChainSectionSchema,
	type ChainPolicy,
	type ChainType,
	defaultChainName,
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
import {
	addIssue,
	addressSchema,
	envAllowlist,
	optionalPositiveBigint,
} from "./env-helpers.js";

/**
 * Which chains the deployment serves: the env vars that say so (GIANO_CHAINS, or the single-chain
 * shorthand), the checks across them, and the resolved chain list the registry is built from.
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
	 * `chainType` explicitly when the two URLs differ. Unset (the single-chain shorthand, or a chain
	 * with no `bundler` section) means `auto`.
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

/** The env vars that name the chains, in the order the env schema lists them. */
export const chainEnvFields = {
	/**
	 * The chains this deployment serves (MC-46): the backend chain document giano-bundler reads
	 * too, one entry per chain — `[{ "chainId": 8453, "name": "Base", "rpcUrl": "…",
	 * "walletApi": { … }, "bundler": { … } }, …]` (packages/contracts/chains.ts).
	 * Mutually exclusive with the single-chain scalar shorthand below: supplying both is a
	 * configuration ERROR, not a merge — silent precedence between two ways of saying the
	 * same thing is how a deployment ends up on a chain nobody chose (§3.4).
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
	 * Single-chain shorthand (MC-47, MC-88): the complete configuration for the self-hosted
	 * profile, normalised internally into a one-entry chain list. A platform admin serving one
	 * chain never needs to know the multi-chain shape exists.
	 */
	CHAIN_ID: z.coerce.number().int().positive().optional(),
	/**
	 * With GIANO_CHAINS: the giano-bundler serving them, e.g. `http://bundler:4337`. Each chain
	 * submits to `<BUNDLER_BASE_URL>/<chainId>` unless its `walletApi.bundlerUrl` names another.
	 */
	BUNDLER_BASE_URL: z
		.string()
		.url()
		.optional()
		.transform((v) => v?.replace(/\/+$/, "")),
	RPC_URL: z.string().url().optional(),
	BUNDLER_URL: z.string().url().optional(),
	/** Single-chain shorthand only; defaulted from the contracts address registry for CHAIN_ID. */
	ENTRYPOINT_ADDRESS: addressSchema.optional(),
	FACTORY_ADDRESS: addressSchema.optional(),
	/**
	 * The wallet implementation FACTORY_ADDRESS must clone. Needed for a chain outside the
	 * registry (a local chain); otherwise the registry's.
	 */
	IMPLEMENTATION_ADDRESS: addressSchema.optional(),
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
	/** Single-chain shorthand only: `any`, or comma-separated addresses. Overrides the stored allowlist. */
	USEROP_ALLOWED_TARGETS: envAllowlist,
	/** Single-chain shorthand only: `any`, or comma-separated addresses. Overrides the stored allowlist. */
	USEROP_ALLOWED_PAYMASTERS: envAllowlist,
};

/** What the chain checks and the chain list read from the parsed environment. */
export type ChainEnv = z.output<z.ZodObject<typeof chainEnvFields>> &
	z.output<z.ZodObject<typeof relayPolicyEnvFields>> & {
		SPONSORSHIP_PAYMASTER_ADDRESS?: string;
	};

/**
 * The cross-field checks on the chain configuration. Returns false when the configuration is too
 * incomplete for the checks that follow it in the env schema, which are then skipped.
 */
export function checkChainEnv(env: ChainEnv, ctx: z.RefinementCtx): boolean {
	const scalarsPresent =
		env.CHAIN_ID !== undefined ||
		env.RPC_URL !== undefined ||
		env.BUNDLER_URL !== undefined;

	if (env.GIANO_CHAINS && scalarsPresent) {
		addIssue(
			ctx,
			"GIANO_CHAINS",
			"GIANO_CHAINS and the CHAIN_ID/RPC_URL/BUNDLER_URL shorthand are mutually exclusive — supply one, not both. " +
				"Silent precedence between two ways of saying the same thing is how a deployment ends up on a chain nobody chose.",
		);
		return false;
	}
	if (!env.GIANO_CHAINS && !scalarsPresent) {
		addIssue(
			ctx,
			"GIANO_CHAINS",
			"either GIANO_CHAINS (a JSON list of chains) or CHAIN_ID + RPC_URL + BUNDLER_URL must be set",
		);
		return false;
	}

	if (!env.GIANO_CHAINS && env.BUNDLER_BASE_URL !== undefined) {
		addIssue(
			ctx,
			"BUNDLER_BASE_URL",
			"BUNDLER_BASE_URL goes with GIANO_CHAINS — the single-chain shorthand names its bundler with BUNDLER_URL",
		);
	}

	if (env.GIANO_CHAINS) {
		// Address-valued scalars cannot be chain-agnostic (MC-61): in multi-chain mode they
		// belong inside each descriptor, never as deployment-wide environment variables.
		for (const [key, present] of [
			["ENTRYPOINT_ADDRESS", env.ENTRYPOINT_ADDRESS !== undefined],
			["FACTORY_ADDRESS", env.FACTORY_ADDRESS !== undefined],
			["IMPLEMENTATION_ADDRESS", env.IMPLEMENTATION_ADDRESS !== undefined],
			[
				"SPONSORSHIP_PAYMASTER_ADDRESS",
				env.SPONSORSHIP_PAYMASTER_ADDRESS !== undefined,
			],
			["USEROP_ALLOWED_TARGETS", env.USEROP_ALLOWED_TARGETS !== undefined],
			[
				"USEROP_ALLOWED_PAYMASTERS",
				env.USEROP_ALLOWED_PAYMASTERS !== undefined,
			],
		] as const) {
			if (present) {
				addIssue(
					ctx,
					key,
					`${key} is single-chain shorthand — with GIANO_CHAINS, set the equivalent field inside each chain descriptor`,
				);
			}
		}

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
	} else {
		if (env.CHAIN_ID === undefined || !env.RPC_URL || !env.BUNDLER_URL) {
			addIssue(
				ctx,
				"CHAIN_ID",
				"the single-chain shorthand needs all of CHAIN_ID, RPC_URL and BUNDLER_URL",
			);
			return false;
		}
		const deployment = gianoAddresses[env.CHAIN_ID];
		if (!env.ENTRYPOINT_ADDRESS && !deployment) {
			addIssue(
				ctx,
				"ENTRYPOINT_ADDRESS",
				`required: chain ${env.CHAIN_ID} is not in the giano-contracts address registry`,
			);
		}
		if (!env.FACTORY_ADDRESS && !deployment) {
			addIssue(
				ctx,
				"FACTORY_ADDRESS",
				`required: chain ${env.CHAIN_ID} is not in the giano-contracts address registry`,
			);
		}
	}
	return true;
}

/**
 * The chain list. Single-chain scalars normalise into a one-entry list (MC-132): single-chain is
 * the degenerate case of N, not a separate mode. Runs only on an environment {@link checkChainEnv}
 * accepted.
 */
export function resolveChains(env: ChainEnv): ResolvedChain[] {
	// Field by field: the descriptor's `walletApi.policy`, else the env var when set. An empty list in a
	// descriptor has always meant "any address" and still does (G6).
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
				source: env.GIANO_CHAINS ? "GIANO_CHAINS" : CHAIN_POLICY_ENV[field],
			};
		}
		return overrides;
	};

	// The single-chain shorthand as one chain. The validation above guarantees every field it reads.
	const singleChain = (): ResolvedChain => {
		const { CHAIN_ID, RPC_URL, BUNDLER_URL } = env;
		if (
			CHAIN_ID === undefined ||
			RPC_URL === undefined ||
			BUNDLER_URL === undefined
		) {
			return unresolvedConfig(
				"the single-chain shorthand needs all of CHAIN_ID, RPC_URL and BUNDLER_URL",
			);
		}
		const deployment = gianoAddresses[CHAIN_ID];
		return {
			chainId: CHAIN_ID,
			name: defaultChainName(CHAIN_ID),
			rpcUrl: RPC_URL,
			bundlerUrl: BUNDLER_URL,
			entryPoint: (env.ENTRYPOINT_ADDRESS ??
				deployment?.entryPoint ??
				unresolvedConfig(
					`chain ${CHAIN_ID} has no entryPoint`,
				)) as `0x${string}`,
			factory: (env.FACTORY_ADDRESS ??
				deployment?.factory ??
				unresolvedConfig(`chain ${CHAIN_ID} has no factory`)) as `0x${string}`,
			implementation: (env.IMPLEMENTATION_ADDRESS ??
				(env.FACTORY_ADDRESS ? undefined : deployment?.implementation)) as
				| `0x${string}`
				| undefined,
			sponsorshipPaymaster: (env.SPONSORSHIP_PAYMASTER_ADDRESS ??
				deployment?.sponsorshipPaymaster) as `0x${string}` | undefined,
			sponsorshipPaymasterDeployBlock: registryDeployBlock(
				env.SPONSORSHIP_PAYMASTER_ADDRESS as `0x${string}` | undefined,
				deployment,
			),
			policy: resolvePolicy({
				allowedTargets: env.USEROP_ALLOWED_TARGETS,
				allowedPaymasters: env.USEROP_ALLOWED_PAYMASTERS,
			}),
		};
	};

	// Single-chain scalars normalise into a one-entry list (MC-132): single-chain is the
	// degenerate case of N, not a separate mode.
	const CHAINS: ResolvedChain[] = env.GIANO_CHAINS
		? env.GIANO_CHAINS.map((descriptor) => {
				const registry = gianoAddresses[descriptor.chainId];
				const { walletApi } = descriptor;
				return {
					chainId: descriptor.chainId,
					name: descriptor.name,
					rpcUrl: descriptor.rpcUrl,
					bundlerUrl:
						walletApi.bundlerUrl ??
						`${env.BUNDLER_BASE_URL}/${descriptor.chainId}`,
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
			})
		: [singleChain()];

	return CHAINS;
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
